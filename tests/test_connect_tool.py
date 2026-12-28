"""Connect a tool, step 1 (approved mockup "Connect a tool"): compact rows in category
blocks, a search box, category filters and a bar with the Next button."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.plugins.registry import available_plugins
from teufelsberg.web.sources import CLASS_ORDER

from .conftest import csrf_header, login


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(make_settings())) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def test_every_tool_has_a_short_line() -> None:
    for name, cls in available_plugins().items():
        if not cls.__module__.startswith("teufelsberg."):
            continue  # a test plugin
        assert cls.tagline, name
        assert len(cls.tagline) <= 60, name
        assert not cls.tagline.endswith("."), name


def test_threat_intelligence_comes_before_vulnerability_feeds() -> None:
    assert CLASS_ORDER.index("ioc-feed") < CLASS_ORDER.index("vulnerability-feed")
    assert CLASS_ORDER[0] == "firewall"
    assert CLASS_ORDER[-1] == "generic"


def test_step_one_is_compact_searchable_and_ordered(client: TestClient) -> None:
    page = client.get("/settings/sources/new").text
    assert 'id="tool-search"' in page
    assert 'class="tool-filters"' in page
    assert re.search(r'<button type="button" class="chip" data-filter="all"', page)
    assert 'class="tool-groups"' in page
    assert 'class="next-bar"' in page
    assert re.search(r'src="/static/wizard\.js\?v=[0-9a-f]{12}"', page)
    assert " style=" not in page
    rows = re.findall(r'<li class="tool" data-search="([^"]+)" data-class="([^"]+)"', page)
    assert len(rows) == len(available_plugins())
    classes = [k for _, k in rows]
    order = [k for k in CLASS_ORDER if k in classes]
    assert sorted(dict.fromkeys(classes), key=order.index) == list(dict.fromkeys(classes))
    firewalls = [s for s, k in rows if k == "firewall"]
    titles = [s.split("|")[1] for s in firewalls]
    assert titles == sorted(titles)
    fortigate = next(s for s, _ in rows if s.startswith("fortigate|"))
    assert "fortinet fortigate" in fortigate  # name, title and short line, lower case
    # each tool's full description sits behind its (i)
    assert page.count('class="tip"') >= len(available_plugins())


def test_the_choice_still_submits_as_before(client: TestClient) -> None:
    page = client.get("/settings/sources/new").text
    assert '<form method="get" action="/settings/sources/new"' in page
    assert 'name="plugin" value="fortigate"' in page
    nxt = client.get("/settings/sources/new", params={"plugin": "fortigate"})
    assert nxt.status_code == 200
    assert "Name and options" in nxt.text


def test_step_two_tries_before_it_creates(client: TestClient) -> None:
    """The try comes right after the options it tries, and the buttons come after every
    field instead of floating over them (UI review, December 2026)."""
    login(client)
    page = client.get("/settings/sources/new", params={"plugin": "ioc-feed"}).text
    assert page.index("Try the address") < page.index("Advanced options")
    assert page.index("Try the address") < page.index('class="next-bar form-end"')
    assert "Connect a tool: Indicator feed" in page
    css = (Path(__file__).parents[1] / "src/teufelsberg/web/static/app.css").read_text()
    assert ".options-form .next-bar.form-end { position: static;" in css
