"""The remaining settings pages in the look of Sources, Inventory and Rules: one head
(title, introduction, counts), no "Back to settings" link (the sidebar and the
breadcrumb lead there), forms in the style of Connect a tool step 2, compact rows."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings

from .conftest import csrf_header, login
from .test_exceptions import _add

PAGES = (
    "/settings",
    "/settings/site",
    "/settings/exceptions",
    "/settings/displays",
    "/settings/notifications",
    "/settings/ai",
    "/settings/retention",
)


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


@pytest.mark.parametrize("path", PAGES)
def test_every_page_has_the_common_head_and_no_back_link(client: TestClient, path: str) -> None:
    page = client.get(path).text
    main = page[page.index("<main") :]
    assert '<section class="panel sources-head">' in main, path
    assert "Back to settings" not in main, path
    assert 'class="crumb"' not in main, path
    assert " style=" not in page, path


def test_the_index_lists_each_page_as_a_compact_row(client: TestClient) -> None:
    page = client.get("/settings").text
    rows = re.findall(r'<li class="set-row"><a class="set-name" href="(/settings/[a-z]+)"', page)
    assert rows == [
        "/settings/sources",
        "/settings/inventory",
        "/settings/site",
        "/settings/exceptions",
        "/settings/rules",
        "/settings/displays",
        "/settings/notifications",
        "/settings/response",
        "/settings/users",
        "/settings/access",
        "/settings/ai",
        "/settings/retention",
    ]


def test_site_forms_use_the_options_style(client: TestClient) -> None:
    """One section per part of the page, labels on the left, Save at each section's foot
    (UI review, December 2026)."""
    page = client.get("/settings/site").text
    # profile, organisation on reports, regulatory workflow (module compliance), contacts,
    # domains, public addresses, where AI may run
    assert page.count('class="sec"') == 7
    assert page.count('class="form-rows"') == 6  # all but contacts
    assert page.count('<div class="sec-foot"><button class="primary" type="submit">') == 6
    assert "add-contact" in page.split('id="contacts"', 1)[1].split('id="domains"', 1)[0]
    assert re.search(r'<input name="lat"[^>]*class="input-coord"', page)
    assert re.search(r'<input name="lon"[^>]*class="input-coord"', page)
    assert re.search(r'<select name="timezone"[^>]*class="input-choice"', page)
    assert re.search(r'<textarea name="domains"[^>]*class="data input-list"', page)


def test_several_sites_are_chosen_in_the_bar(
    make_settings: Callable[..., Settings],
) -> None:
    settings = make_settings(
        sites=[
            {"name": "default", "internal_networks": ["192.0.2.0/24"]},
            {"name": "branch", "internal_networks": ["198.51.100.0/24"]},
        ]
    )
    with TestClient(create_app(settings)) as c:
        login(c)
        page = c.get("/settings/site", params={"site": "branch"}).text
        bar = page.split('class="list-bar"', 1)[1].split("</nav>", 1)[0]
        assert re.search(r'href="/settings/site\?site=branch"[^>]*aria-current="page"', bar)
        assert 'href="/settings/site?site=default"' in bar
        assert 'class="sites"' not in page


def test_exceptions_expiring_soon_come_first_as_tags(client: TestClient) -> None:
    assert _add(client, reason="weekly scan by the NAS", days=90).status_code == 201
    assert (
        _add(client, actor="192.0.2.77", reason="vendor test this week", days=3).status_code == 201
    )
    page = client.get("/settings/exceptions").text
    actors = re.findall(r'<span class="exc-actor">([^<]+)</span>', page)
    assert actors[0] == "192.0.2.77"
    first = page.split(">192.0.2.77<", 1)[1].split("</li>", 1)[0]
    assert 'class="tag tag-open"' in first
    summary = page.split('class="dev-summary"', 1)[1].split("</p>", 1)[0]
    assert "2 exceptions" in summary
    assert "1 expiring soon" in summary
    assert 'class="input-num"' in page  # the renew days


def test_displays_pairing_and_rows(client: TestClient) -> None:
    page = client.get("/settings/displays").text
    assert '<ol class="steps">' in page
    assert re.search(r'<input name="code"[^>]*class="input-code"', page)
    assert '<fieldset class="opt-group">' in page


def test_retention_days_sit_beside_their_unit(client: TestClient) -> None:
    page = client.get("/settings/retention").text
    assert 'class="options-form"' in page
    rows = re.findall(
        r'<span class="num-row"><input class="input-num"[^>]*><span class="unit">days</span>', page
    )
    assert len(rows) >= 3


def test_no_page_keeps_the_old_wide_form_grid() -> None:
    root = Path(__file__).resolve().parent.parent / "src/teufelsberg/web/templates"
    for name in (
        "settings_site.html",
        "settings_exceptions.html",
        "settings_displays.html",
        "settings_retention.html",
    ):
        text = (root / name).read_text(encoding="utf-8")
        assert "form-grid" not in text, name
        assert "narrow-input" not in text, name
