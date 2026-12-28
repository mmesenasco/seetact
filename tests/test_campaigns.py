# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Campaigns (ADR 0077): what ties episodes, what does not, and what a person decides.
The bench (``test_correlation_bench.py``) measures the rules; here each has its case.
Addresses are RFC 5737 and RFC 3849, names are invented."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.bootstrap import create_user
from teufelsberg.campaigns import COMMON_NETWORKS, Facts, Linker, facts_of
from teufelsberg.config import Settings
from teufelsberg.web import views

from .conftest import csrf_header, login
from .helpers import run_sql
from .ingest_support import _process, call, ev, runtime_of

T0 = datetime(2026, 12, 20, 9, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)


def _facts(id_: str, actor: str, at: datetime, **kw: Any) -> Facts:
    kw = {"network": actor.rpartition(".")[0] or actor, "machines": frozenset({"web"}), **kw}
    return Facts(id=id_, actor=actor, start=at, end=at, began=(("ids", at),), **kw)


def _linker(*facts: Facts, old: bool = True) -> Linker:
    """A site with a week of memory, unless it is young."""
    linker = Linker(T0 - timedelta(days=7) if old else None)
    for f in facts:
        linker.add(f)
    return linker


def _crowd(n: int, at: datetime, **kw: Any) -> list[Facts]:
    return [_facts(f"n{i}", f"2001:db8:{i:x}::7", at, **kw) for i in range(n)]


A = _facts("a", "203.0.113.5", T0, techniques=frozenset({"x", "y"}))


def _kinds(reasons: Any) -> list[str]:
    return [r["kind"] for r in reasons]


# --- the rules ----------------------------------------------------------------------------------


def test_an_address_that_comes_back_within_a_week() -> None:
    again = replace(A, id="b", start=T0 + 6 * 24 * HOUR, end=T0 + 6 * 24 * HOUR)
    found = _linker(A, again).consider("b")
    assert found.partner == "a"
    assert "address" in _kinds(found.reasons)
    late = replace(A, id="b", start=T0 + 8 * 24 * HOUR, end=T0 + 8 * 24 * HOUR)
    assert _linker(A, late).consider("b").partner is None


def test_two_medium_reasons_tie_and_one_is_only_said() -> None:
    other = _facts("b", "198.51.100.9", T0 + HOUR, techniques=frozenset({"x", "y"}))
    alone = _linker(A, replace(other, machines=frozenset({"mail"}))).consider("b")
    assert alone.partner is None
    ((episode, why),) = alone.suspected
    assert (episode, _kinds(why)) == ("a", ["techniques"])
    both = _linker(A, other).consider("b")
    assert both.partner == "a"
    assert _kinds(both.reasons) == ["techniques", "machine"]
    # after a day the same two are no longer enough: said, not tied
    later = replace(other, start=T0 + 30 * HOUR, end=T0 + 30 * HOUR)
    found = _linker(A, later).consider("b")
    assert found.partner is None
    assert found.suspected


@pytest.mark.parametrize("kind", ["cves", "accounts", "techniques"])
def test_what_everybody_does_ties_nobody(kind: str) -> None:
    value = {kind: frozenset({"CVE-2020-0001", "two"})}
    a = _facts("a", "203.0.113.5", T0, **value)
    b = _facts("b", "198.51.100.9", T0 + HOUR, **value)
    assert _linker(a, b).consider("b").partner == "a"
    crowd = _crowd(COMMON_NETWORKS + 1, T0 - timedelta(days=3), **value)
    found = _linker(a, b, *crowd).consider("b")
    assert found.partner is None
    assert found.suspected == ()


def test_a_campaign_that_starts_today_does_not_hide_itself() -> None:
    """Many networks with one new exploit in a day are the campaign, not the background."""
    mark = {"cves": frozenset({"CVE-2026-0007"})}
    linker = _linker()
    for i in range(20):
        f = _facts(f"e{i}", f"2001:db8:{i:x}::7", T0 + i * HOUR / 2, **mark)
        linker.add(f)
        found = linker.consider(f.id)
        if found.partner:
            linker.join("c", found.partner, found.partner)
            linker.join("c", found.partner, f.id)
        elif found.campaign:
            linker.join(found.campaign, "e0", f.id)
    assert len(linker.campaigns["c"].members) == 20
    # days later the campaign's own members still do not make its mark common
    late = _facts("late", "198.51.100.9", T0 + 32 * HOUR, **mark)
    linker.add(late)
    assert linker.consider("late").campaign == "c"


def test_a_young_memory_proves_nothing_rare() -> None:
    mark = {"cves": frozenset({"CVE-2026-0007"})}
    crowd = _crowd(COMMON_NETWORKS + 1, T0, **mark)
    late = _facts("b", "198.51.100.9", T0 + HOUR, **mark)
    assert _linker(*crowd, late, old=False).consider("b").partner is None


def test_the_same_moment_or_the_same_machine_alone_say_nothing() -> None:
    a = _facts("a", "203.0.113.5", T0, techniques=frozenset({"x"}))
    b = _facts("b", "198.51.100.9", T0 + timedelta(seconds=2), techniques=frozenset({"z"}))
    busy = _crowd(COMMON_NETWORKS, T0 - timedelta(days=3))  # everybody reaches this machine
    found = _linker(a, b, *busy).consider("b")
    assert (found.partner, found.suspected) == (None, ())


def test_a_large_provider_is_not_one_actor() -> None:
    org = {"organisation": "as64500", "organisation_name": "Hosting (AS64500)"}
    a = _facts("a", "203.0.113.5", T0, **org)
    b = _facts("b", "198.51.100.9", T0 + HOUR, **org)
    found = _linker(a, b).consider("b")
    assert (found.partner, found.suspected) == (None, ())  # alone it says nothing
    marks = {"techniques": frozenset({"x", "y"}), "machines": frozenset({"mail"})}
    a, b = replace(a, **marks), replace(b, techniques=frozenset({"x", "y"}))
    assert _kinds(_linker(a, b).consider("b").reasons) == ["organisation", "techniques"]
    crowd = _crowd(COMMON_NETWORKS + 1, T0 - timedelta(days=3), **org)
    assert _linker(a, b, *crowd).consider("b").partner is None


def test_a_research_scanner_is_tied_by_its_address_only() -> None:
    same = replace(A, id="b", actor="203.0.113.6", start=T0 + HOUR, end=T0 + HOUR)
    assert _linker(A, same).consider("b").partner == "a"
    found = _linker(A, replace(same, scanner=True)).consider("b")
    assert (found.partner, found.suspected) == (None, ())


def test_no_chains() -> None:
    """The last one is tied to one that joined, not to the one that began it."""
    b = _facts("b", "198.51.100.9", T0 + HOUR, techniques=frozenset({"x", "y", "p", "q"}))
    c = _facts(
        "c",
        "2001:db8:c::1",
        T0 + 2 * HOUR,
        techniques=frozenset({"p", "q"}),
        machines=frozenset({"mail"}),
    )
    linker = _linker(A, b, c)
    linker.join("k", "a", "a")
    linker.join("k", "a", "b")
    assert linker.consider("c").campaign is None


def test_what_a_person_set_apart_stays_apart() -> None:
    again = replace(A, id="b", start=T0 + HOUR, end=T0 + HOUR)
    linker = _linker(A, again)
    linker.apart.add(frozenset(("a", "b")))
    found = linker.consider("b")
    assert (found.partner, found.suspected) == (None, ())


def test_facts_leave_out_what_does_not_count() -> None:
    def event(**kw: Any) -> dict[str, Any]:
        at = T0.isoformat()
        return {
            "id": "e",
            "source": "ids",
            "received_at": at,
            "observed_at": at,
            "actor": "203.0.113.5",
            "type": "t",
            **kw,
        }

    looked = event(attributes={"attack_tactic": "reconnaissance", "signature_id": 1})
    did = event(attributes={"signature_id": 2, "cve": "CVE-2026-0001"}, target="web")
    expected = event(attributes={"signature_id": 3}, expected=True)
    facts = facts_of([looked, did, expected], "e")
    assert facts is not None
    assert facts.techniques == {"signature_id:2"}
    assert facts.traits() >= {("cve", "CVE-2026-0001 web"), ("machine", "web")}
    assert facts_of([event(actor="192.168.1.5", actor_internal=True)], "e") is None


# --- through the app -----------------------------------------------------------------------------


@pytest.fixture
def client(make_settings: Callable[..., Settings], secret_file: Path) -> Iterator[TestClient]:
    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[
            {"name": "ids", "plugin": "echo", "secret_file": secret_file},
            {"name": "crowdsec", "plugin": "echo", "secret_file": secret_file},
        ],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


NOW = datetime.now(UTC).replace(microsecond=0)


def _visit(c: TestClient, actor: str, hours_ago: float, source: str = "ids", **kw: Any) -> None:
    at = NOW - timedelta(hours=hours_ago)
    _process(c, [ev(actor=actor, observed=at, **kw)], at, source=source)


def _sweep(c: TestClient) -> None:
    call(c, runtime_of(c).campaigns.sweep)


def _episodes(c: TestClient) -> list[dict[str, Any]]:
    return list(c.get("/api/v1/episodes").json()["items"])


def _campaigns(c: TestClient) -> list[dict[str, Any]]:
    return list(c.get("/api/v1/campaigns").json()["items"])


def test_an_address_that_returns_is_one_campaign(client: TestClient) -> None:
    for hours in (6, 4, 2):
        _visit(client, "203.0.113.5", hours)
    _visit(client, "198.51.100.9", 3, type_="other", target="mail")
    _sweep(client)
    (found,) = _campaigns(client)
    assert (found["episodes"], found["events"], found["actors"]) == (3, 3, ["203.0.113.5"])
    detail = client.get(f"/api/v1/campaigns/{found['id']}").json()
    assert [m["founder"] for m in detail["members"]] == [False, False, True]
    first_reason = detail["members"][0]["why"][0]["text"]
    assert first_reason == "the same address, which came back"
    assert detail["members"][-1]["why"] == []
    listed = {e["actor"]: e["campaign"] for e in _episodes(client)}
    assert listed["203.0.113.5"]["id"] == found["id"]
    assert listed["198.51.100.9"] is None
    _sweep(client)  # nothing new: nothing changes
    assert _campaigns(client) == [found]
    # a visit after a restart joins the same one
    runtime_of(client).campaigns.forget()
    _visit(client, "203.0.113.5", 0.5)
    _sweep(client)
    (again,) = _campaigns(client)
    assert (again["id"], again["episodes"]) == (found["id"], 4)


def test_a_suspected_relation_is_said_on_both_and_changes_nothing(client: TestClient) -> None:
    _visit(client, "203.0.113.5", 5, target="web")
    _visit(client, "203.0.113.77", 2, type_="other", target="mail")
    level = client.get("/api/v1/status").text
    _sweep(client)
    assert _campaigns(client) == []
    a, b = _episodes(client)
    assert [r["episode"] for r in a["related"]] == [b["first_event_id"]]
    assert [r["episode"] for r in b["related"]] == [a["first_event_id"]]
    assert a["related"][0]["why"][0]["text"] == "the same network (203.0.113.0/24)"
    assert client.get("/api/v1/status").text == level


def test_a_person_joins_and_takes_out(client: TestClient) -> None:
    _visit(client, "203.0.113.5", 5, target="web")
    _visit(client, "203.0.113.77", 2, type_="other", target="mail")
    _sweep(client)
    b, a = (e["first_event_id"] for e in _episodes(client))
    r = client.post(f"/api/v1/episodes/{a}/relations", json={"other": b, "same": True})
    assert r.status_code == 200, r.text
    campaign = r.json()["campaign"]
    detail = client.get(f"/api/v1/campaigns/{campaign}").json()
    assert {m["added_by"] for m in detail["members"]} == {"person"}
    assert all(e["related"] == [] for e in _episodes(client))
    said = client.post(f"/api/v1/episodes/{a}/relations", json={"other": b, "same": False})
    assert said.status_code == 409
    out = client.delete(f"/api/v1/campaigns/{campaign}/episodes/{b}")
    assert out.json() == {"campaign": None}  # one episode alone is not a campaign
    _sweep(client)
    assert _campaigns(client) == []
    assert all(e["related"] == [] for e in _episodes(client))  # not said again
    actions = run_sql(
        runtime_of(client).settings,
        text("SELECT action FROM audit_entry WHERE action LIKE 'campaign.%' ORDER BY seq"),
    )
    assert [x[0] for x in actions] == ["campaign.joined", "campaign.episode_removed"]


def test_not_related_is_not_said_again(client: TestClient) -> None:
    _visit(client, "203.0.113.5", 5, target="web")
    _visit(client, "203.0.113.77", 2, type_="other", target="mail")
    _sweep(client)
    b, a = (e["first_event_id"] for e in _episodes(client))
    body = {"other": b, "same": False}
    assert client.post(f"/api/v1/episodes/{a}/relations", json=body).json() == {"campaign": None}
    runtime_of(client).campaigns.forget()
    _sweep(client)
    assert all(e["related"] == [] for e in _episodes(client))
    bad = client.post(f"/api/v1/episodes/{a}/relations", json={"other": a, "same": True})
    assert bad.status_code == 422
    gone = client.post(f"/api/v1/episodes/{a}/relations", json={"other": "none", "same": True})
    assert gone.status_code == 404


def test_two_campaigns_a_person_joins_keep_the_older_address(client: TestClient) -> None:
    for hours in (9, 8):
        _visit(client, "203.0.113.5", hours)
    for hours in (5, 4):
        _visit(client, "198.51.100.9", hours, type_="other", target="mail")
    _sweep(client)
    newer, older = _campaigns(client)
    ids = {c["actors"][0]: c["id"] for c in (newer, older)}
    eps = {e["actor"]: e["first_event_id"] for e in _episodes(client)}
    r = client.post(
        f"/api/v1/episodes/{eps['198.51.100.9']}/relations",
        json={"other": eps["203.0.113.5"], "same": True},
    )
    assert r.json()["campaign"] == ids["203.0.113.5"]
    (one,) = _campaigns(client)
    assert (one["episodes"], one["actor_count"]) == (4, 2)
    # a link to the other one still opens
    moved = client.get(f"/api/v1/campaigns/{ids['198.51.100.9']}").json()
    assert moved["id"] == ids["203.0.113.5"]


def test_campaigns_go_with_their_events(client: TestClient) -> None:
    for hours in (6, 4, 2):
        _visit(client, "203.0.113.5", hours)
    _sweep(client)
    (found,) = _campaigns(client)
    rt = runtime_of(client)
    refs = [
        m["first_event_id"]
        for m in client.get(f"/api/v1/campaigns/{found['id']}").json()["members"]
    ]

    from teufelsberg.campaign_book import purge
    from teufelsberg.db.models import Event

    async def delete_events(ids: list[str]) -> None:
        async with rt.sessionmaker.begin() as s:
            for i in ids:
                await s.delete(await s.get(Event, i))
            await s.flush()
            await purge(s, ids, rt.site_ids["default"])

    call(client, lambda: delete_events([refs[-1]]))  # the one that began it
    left = client.get(f"/api/v1/campaigns/{found['id']}").json()
    assert (left["episodes"], left["members"][-1]["founder"]) == (2, True)
    call(client, lambda: delete_events([refs[1]]))
    assert client.get(f"/api/v1/campaigns/{found['id']}").status_code == 404


def test_the_sites_own_addresses_and_devices_make_no_campaign(client: TestClient) -> None:
    for hours in (6, 4, 2):
        _visit(client, "192.0.2.50", hours)
    _sweep(client)
    assert _campaigns(client) == []


# --- the pages ----------------------------------------------------------------------------------


def _token(c: TestClient) -> dict[str, str]:
    return {"csrf_token": c.headers["X-CSRF-Token"]}


def _two_apart(c: TestClient) -> tuple[str, str]:
    """Two episodes that may be related: the older, the newer."""
    _visit(c, "203.0.113.5", 5, target="web")
    _visit(c, "203.0.113.77", 2, type_="other", target="mail")
    _sweep(c)
    b, a = (e["first_event_id"] for e in _episodes(c))
    return a, b


def test_a_campaign_is_one_row_that_hides_nothing(client: TestClient) -> None:
    for hours in (6, 4, 2):
        _visit(client, "203.0.113.5", hours)
    _visit(client, "198.51.100.9", 3, type_="other", target="mail")
    _sweep(client)
    (found,) = _campaigns(client)
    for page in (client.get("/").text, client.get("/events").text):
        assert page.count('class="episode campaign"') == 1
        assert "campaign, 3 episodes" in page
        assert f'href="/campaigns/{found["id"]}"' in page
        assert page.count("Open the episode") == 4  # three inside, one beside
    assert "4 events, 4 episodes, 1 campaign" in client.get("/events").text
    assert 'class="episode campaign"' not in client.get("/events?view=all").text


def test_a_row_says_when_its_campaign_is_not_all_here() -> None:
    row = {
        **{"site": "default", "actor": "203.0.113.5", "events": 1, "max_severity": 40},
        **{"types": ["probe"], "targets": ["web"], "machines": [], "sources": ["ids"]},
        **{"outcome": None, "reach": "knock", "campaign": {"id": "c", "episodes": 5}},
        "first_seen_at": NOW.isoformat(),
        "last_seen_at": NOW.isoformat(),
    }
    (alone,) = views.with_campaigns([row], NOW)
    assert alone["of_campaign"]["episodes"] == 5
    (together,) = views.with_campaigns([row, row], NOW)
    assert (together["visits"], together["elsewhere"]) == (5, 3)


def test_the_page_says_why_each_episode_is_there(client: TestClient) -> None:
    for hours in (6, 4, 2):
        _visit(client, "203.0.113.5", hours)
    _sweep(client)
    (found,) = _campaigns(client)
    page = client.get(f"/campaigns/{found['id']}").text
    assert "Here because of the same address, which came back" in page
    assert "The campaign began with this one" in page
    assert "Start a case" in page
    assert client.get("/campaigns/none").status_code == 404


def test_one_case_for_the_whole_campaign(client: TestClient) -> None:
    for hours in (6, 4, 2):
        _visit(client, "203.0.113.5", hours)
    _sweep(client)
    (found,) = _campaigns(client)
    url = f"/campaigns/{found['id']}/case"
    r = client.post(url, data={**_token(client), "title": "Probing"}, follow_redirects=False)
    case = client.get(f"/api/v1{r.headers['location']}").json()
    assert (case["title"], len(case["episodes"])) == ("Probing", 3)
    # the episodes are taken: said, and no second case
    r = client.post(url, data={**_token(client), "title": "Again"})
    assert "No case was started" in r.text
    assert len(client.get("/api/v1/cases").json()["items"]) == 1


def test_same_story_and_not_related_on_the_episodes_page(client: TestClient) -> None:
    a, b = _two_apart(client)
    page = client.get(f"/episodes/{a}").text
    assert "Same story" in page
    assert "Not related" in page
    data = {**_token(client), "other": b, "answer": "same"}
    r = client.post(f"/episodes/{a}/relations", data=data, follow_redirects=False)
    assert r.headers["location"].startswith("/campaigns/")
    campaign = r.headers["location"]
    # out again: one episode alone is not a campaign, so its own page opens
    r = client.post(f"{campaign}/episodes/{b}/remove", data=_token(client), follow_redirects=False)
    assert r.headers["location"] == f"/episodes/{b}"
    assert "Same story" not in client.get(f"/episodes/{a}").text  # not asked again


def test_not_related_from_the_page(client: TestClient) -> None:
    a, b = _two_apart(client)
    data = {**_token(client), "other": b, "answer": "apart"}
    r = client.post(f"/episodes/{a}/relations", data=data, follow_redirects=False)
    assert r.headers["location"] == f"/episodes/{a}"
    assert "Same story" not in client.get(f"/episodes/{a}").text
    assert _campaigns(client) == []
    r = client.post(f"/episodes/{a}/relations", data={**data, "other": "none"})
    assert "story_error=1" in str(r.url)


def test_a_campaign_joined_to_another_opens_there(client: TestClient) -> None:
    for hours in (9, 8):
        _visit(client, "203.0.113.5", hours)
    for hours in (5, 4):
        _visit(client, "198.51.100.9", hours, type_="other", target="mail")
    _sweep(client)
    ids = {c["actors"][0]: c["id"] for c in _campaigns(client)}
    eps = {e["actor"]: e["first_event_id"] for e in _episodes(client)}
    body = {"other": eps["203.0.113.5"], "same": True}
    client.post(f"/api/v1/episodes/{eps['198.51.100.9']}/relations", json=body)
    r = client.get(f"/campaigns/{ids['198.51.100.9']}", follow_redirects=False)
    assert r.headers["location"] == f"/campaigns/{ids['203.0.113.5']}"


def test_a_viewer_reads_the_pages_without_buttons(client: TestClient) -> None:
    a, b = _two_apart(client)
    joined = client.post(f"/api/v1/episodes/{a}/relations", json={"other": b, "same": True})
    campaign = joined.json()["campaign"]
    rt = runtime_of(client)
    password = "a long enough password 1"
    call(client, lambda: create_user(rt.writer, "vera", password, "viewer", False, "t"))
    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    assert login(client, "vera", password) == 303
    client.headers.update(csrf_header(client))
    page = client.get(f"/campaigns/{campaign}").text
    assert "Its episodes" in page
    assert "Take out" not in page
    assert "Start a case" not in page
    for url in (f"/campaigns/{campaign}/case", f"/campaigns/{campaign}/episodes/{b}/remove"):
        assert client.post(url, data={**_token(client), "title": "x"}).status_code == 403
    data = {**_token(client), "other": b, "answer": "same"}
    assert client.post(f"/episodes/{a}/relations", data=data).status_code == 403
