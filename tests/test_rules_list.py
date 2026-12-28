"""Rules in the look of Sources and Inventory: counts, filter links, waiting rules first
(blind spots), tags for tactic, severity and kind, and a link that opens Connect a tool
already filtered on the kind of source a waiting rule needs."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.engine.correlation.rules import load_rules

from .conftest import login

LIBRARY = load_rules(None)
STATIC = Path(__file__).resolve().parent.parent / "src/teufelsberg/web/static"


@pytest.fixture
def client(ingest_client: TestClient) -> TestClient:
    login(ingest_client)
    return ingest_client


def _rule_ids(page: str) -> list[str]:
    return re.findall(r'<span class="rule-id">([^<]+)</span>', page)


def _statuses(page: str) -> list[str]:
    return re.findall(r'<li class="rule rule-(waiting|active)"', page)


def test_active_rules_first_then_waiting_ones_grouped_by_the_tool_they_need(
    client: TestClient,
) -> None:
    """UI review, December 2026: the active rules as a compact list, then the waiting ones
    grouped by the kind of tool that would unblock them, the largest group first."""
    page = client.get("/settings/rules").text
    statuses = _statuses(page)
    assert len(statuses) == len(LIBRARY)
    assert statuses == sorted(statuses, key=lambda s: s != "active")
    active = page.split('id="active"', 1)[1].split("</section>", 1)[0]
    titles = re.findall(
        r'<li class="rule rule-active">\s*<span class="rule-text">\s*<b>([^<]+)</b>', active
    )
    assert titles == sorted(titles, key=str.lower)
    waiting = page.split('id="waiting"', 1)[1].split("</section>", 1)[0]
    counts = [int(n) for n in re.findall(r'<span class="need-count">(\d+) rules?</span>', waiting)]
    assert counts == sorted(counts, reverse=True)
    assert sum(counts) == statuses.count("waiting")
    assert " style=" not in page


def test_the_summary_and_the_bar_count_both_states(client: TestClient) -> None:
    page = client.get("/settings/rules").text
    n_wait = _statuses(page).count("waiting")
    n_act = _statuses(page).count("active")
    summary = page.split('class="dev-summary"', 1)[1].split("</p>", 1)[0]
    assert f"{len(LIBRARY)} rules" in summary
    assert f"{n_act} active" in summary
    assert f"{n_wait} waiting for a tool" in summary
    bar = page.split('class="list-bar"', 1)[1].split("</nav>", 1)[0]
    assert re.search(
        rf'href="/settings/rules"[^>]*aria-current="page"[^>]*>All {len(LIBRARY)}<', bar
    )
    assert re.search(
        rf'href="/settings/rules\?show=waiting"[^>]*>Waiting for a tool {n_wait}<', bar
    )
    assert re.search(rf'href="/settings/rules\?show=active"[^>]*>Active {n_act}<', bar)


@pytest.mark.parametrize("show", ["waiting", "active"])
def test_a_filter_keeps_one_state(client: TestClient, show: str) -> None:
    page = client.get("/settings/rules", params={"show": show}).text
    assert set(_statuses(page)) == {show}
    assert re.search(rf'href="/settings/rules\?show={show}"[^>]*aria-current="page"', page)


def test_rows_carry_tags_and_the_id(client: TestClient) -> None:
    page = client.get("/settings/rules").text
    assert "corr.detection_then_c2" in _rule_ids(page)
    row = page.split(">corr.detection_then_c2<", 1)[1].split("</li>", 1)[0]
    assert 'class="tag"' in row
    assert re.search(r'class="tag tag-sev-[a-z]+"', row)


def test_a_waiting_rule_links_to_connect_a_tool_filtered(client: TestClient) -> None:
    page = client.get("/settings/rules").text
    group = page.split(">corr.detection_then_c2<", 1)[0].rsplit('<details class="need-group">', 1)[
        1
    ]
    assert 'href="/settings/sources/new?class=endpoint"' in group
    assert "Endpoint" in group
    row = page.split(">corr.detection_then_c2<", 1)[1].split("</li>", 1)[0]
    assert "waits for" in row


def test_connect_a_tool_opens_on_the_requested_category(client: TestClient) -> None:
    page = client.get("/settings/sources/new", params={"class": "endpoint"}).text
    assert re.search(r'data-filter="endpoint" aria-pressed="true"', page)
    assert re.search(r'data-filter="all" aria-pressed="false"', page)
    # an unknown category falls back to all
    page = client.get("/settings/sources/new", params={"class": "moon"}).text
    assert re.search(r'data-filter="all" aria-pressed="true"', page)
    js = (STATIC / "wizard.js").read_text(encoding="utf-8")
    assert '.chip[aria-pressed="true"]' in js  # the script starts from the marked chip


def test_several_sites_are_chosen_in_the_bar(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    settings = make_settings(
        sites=[
            {"name": "default", "internal_networks": ["192.0.2.0/24"]},
            {"name": "branch", "internal_networks": ["198.51.100.0/24"]},
        ],
        sources=[{"name": "echo", "plugin": "echo", "secret_file": secret_file}],
    )
    with TestClient(create_app(settings)) as c:
        login(c)
        page = c.get("/settings/rules").text
        assert re.search(r'<select name="site"', page)
        assert "<option selected>branch</option>" in page  # the first site, sorted
        assert set(_statuses(page)) == {"waiting"}  # no source on the branch site
        other = c.get("/settings/rules", params={"site": "default"}).text
        assert "<option selected>default</option>" in other
        assert "active" in _statuses(other)
        assert c.get("/settings/rules", params={"site": "moon"}).status_code == 200
