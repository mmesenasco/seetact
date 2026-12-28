# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""One machine, one name (ADR 0053, amended): the names of a device, used when events are
read; proposals a person answers. Addresses are RFC 5737, names are invented."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from starlette.testclient import TestClient

from teufelsberg.ai.episode_source import load_episode
from teufelsberg.app import create_app
from teufelsberg.assessment import assess
from teufelsberg.config import Settings
from teufelsberg.db.models import Asset
from teufelsberg.machines import Machines, key_of, proposals
from teufelsberg.neighbours import groups

from .conftest import csrf_header, login
from .helpers import run_sql
from .ingest_support import _process, call, ev, runtime_of

T0 = datetime(2026, 12, 20, 9, 0, tzinfo=UTC)
PROXY = "192.0.2.10"
SITE = "cloud.example.org"


def _asset(id_: str, **kw: Any) -> Asset:
    kw = {"name": id_.title(), "declared_at": T0, "other_names": [], "serves": [], **kw}
    return Asset(id=id_, site_id="s", first_seen_at=T0, last_seen_at=T0, seen_via=[], **kw)


# --- names ------------------------------------------------------------------------------------


def test_names_are_compared_as_two_tools_would_write_them() -> None:
    assert key_of("Cloud.Example.org.") == SITE
    assert key_of("cloud.example.org:443") == SITE
    assert key_of("192.0.2.10:443") == PROXY
    assert key_of("[2001:DB8::1]:443") == "2001:db8::1"
    assert key_of("2001:db8:0::1") == "2001:db8::1"
    assert key_of(None) == ""


def test_a_site_belongs_to_the_proxy_and_the_server_is_named_beside_it() -> None:
    m = Machines(
        [
            _asset("proxy", ip=PROXY, other_names=[SITE, "203.0.113.1"]),
            _asset("nas", ip="192.0.2.20", serves=[SITE]),
        ]
    )
    assert m.places([SITE, PROXY, "other"]) == [
        {"id": "proxy", "name": "Proxy", "targets": [SITE, PROXY]}
    ]
    assert m.served([SITE]) == [{"site": SITE, "by": [{"id": "nas", "name": "Nas"}]}]
    assert m.all_names([SITE, None, "other"]) == {SITE, PROXY, "203.0.113.1", "other"}


def test_a_host_name_a_device_gave_itself_makes_no_link() -> None:
    m = Machines([_asset("guest", ip="192.0.2.99", hostname=SITE, name=None, declared_at=None)])
    assert m.get(SITE) is None


def test_what_a_person_said_comes_before_a_device_nobody_named() -> None:
    found = _asset("found", ip="192.0.2.11", name=None, declared_at=None)
    said = _asset("proxy", ip=PROXY, other_names=["192.0.2.11"])
    machine = Machines([found, said]).get("192.0.2.11")
    assert machine is not None
    assert machine.id == "proxy"


def test_neighbours_on_two_names_of_one_machine_are_together() -> None:
    def ep(n: int, target: str, machines: list[dict[str, Any]]) -> dict[str, Any]:
        at = T0.isoformat()
        return {
            "id": f"ep-{n}",
            "site": "default",
            "actor": f"203.0.113.{n}",
            "first_seen_at": at,
            "last_seen_at": at,
            "events": 1,
            "count": 1,
            "types": [f"kind-{n}"],
            "targets": [target],
            "sources": ["x"],
            "machines": machines,
            "max_severity": 10,
            "outcome": None,
            "reach": None,
            "items": [],
        }

    def one(t: str) -> list[dict[str, Any]]:
        return [{"id": "proxy", "name": "Proxy", "targets": [t]}]

    apart = [ep(1, SITE, []), ep(2, PROXY, [])]
    assert groups(apart, lambda _ip: None) == []
    same = [ep(1, SITE, one(SITE)), ep(2, PROXY, one(PROXY))]
    assert len(groups(same, lambda _ip: None)) == 1


# --- proposals --------------------------------------------------------------------------------


def _propose(seen: list[tuple[str, str, str, datetime]], assets: list[Asset], **kw: Any) -> Any:
    return proposals(
        seen,
        Machines(assets),
        internal=lambda a: a.startswith("192.0.2."),
        own=lambda a: a == "203.0.113.1",
        **kw,
    )


def _visits(n: int, *targets: tuple[str, str], apart_s: int = 20) -> Any:
    return [
        (f"198.51.100.{i}", target, source, T0 + timedelta(hours=i, seconds=apart_s * k))
        for i in range(n)
        for k, (target, source) in enumerate(targets)
    ]


BOTH = ((PROXY, "ids"), (SITE, "crowdsec"))


def test_a_name_reached_with_a_device_by_several_addresses_is_proposed() -> None:
    (p,) = _propose(_visits(3, *BOTH), [_asset("proxy", ip=PROXY)])
    assert (p["name"], p["with"], p["address"], p["actors"]) == (SITE, "proxy", PROXY, 3)
    assert p["sources"] == ["crowdsec", "ids"]


@pytest.mark.parametrize(
    "seen",
    [
        _visits(2, *BOTH),  # too few addresses
        _visits(5, *BOTH, apart_s=300),  # not together
        _visits(5, (PROXY, "ids"), (SITE, "ids")),  # one tool names them apart
        # who sweeps the network reaches every machine in the same minute
        _visits(9, (PROXY, "ids"), ("192.0.2.20", "ids"), (SITE, "crowdsec")),
    ],
)
def test_without_clear_support_nothing_is_proposed(seen: Any) -> None:
    assert _propose(seen, [_asset("proxy", ip=PROXY), _asset("nas", ip="192.0.2.20")]) == []


def test_one_address_that_repeats_itself_counts_once() -> None:
    seen = [("198.51.100.1", t, s, T0 + timedelta(hours=i)) for i in range(20) for t, s in BOTH]
    assert _propose(seen, [_asset("proxy", ip=PROXY)]) == []


def test_what_is_known_or_refused_is_not_proposed() -> None:
    seen = _visits(5, *BOTH)
    assert _propose(seen, [_asset("proxy", ip=PROXY, other_names=[SITE])]) == []
    assert _propose(seen, [_asset("proxy", ip=PROXY)], refused={(SITE, "proxy")}) == []


def test_a_public_address_of_the_site_waits_for_its_device() -> None:
    seen = _visits(4, ("203.0.113.1", "fw"), (SITE, "crowdsec"))
    (p,) = _propose(seen, [])
    assert (p["name"], p["with"], p["device"]) == (SITE, "203.0.113.1", None)
    # an address that is not the site's says nothing
    assert _propose(_visits(4, ("203.0.113.77", "fw"), (SITE, "crowdsec")), []) == []


# --- through the app ---------------------------------------------------------------------------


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


def _declare(c: TestClient, **body: Any) -> dict[str, Any]:
    r = c.post("/api/v1/assets?site=default", json=body)
    assert r.status_code == 201, r.text
    return dict(r.json())


def _traffic(c: TestClient, n: int = 4) -> None:
    now = datetime.now(UTC).replace(microsecond=0)
    for i in range(n):
        at = now - timedelta(minutes=30 * (i + 1))
        actor = f"203.0.113.{40 + i}"
        for source, target, kind in (("ids", PROXY, "scan"), ("crowdsec", SITE, "probing")):
            event = ev(actor=actor, type_=kind, observed=at, target=target)
            _process(c, [event], at, source=source)


def test_an_episode_names_the_machine_and_keeps_the_site(client: TestClient) -> None:
    _traffic(client, 1)
    (ep,) = client.get("/api/v1/episodes").json()["items"]
    assert ep["machines"] == []
    assert set(ep["targets"]) == {PROXY, SITE}

    proxy = _declare(client, name="Proxy", ip=PROXY, other_names=[SITE.upper()])
    nas = _declare(client, name="NAS", ip="192.0.2.20", serves=[SITE])
    assert (proxy["other_names"], nas["serves"]) == ([SITE], [SITE])
    (ep,) = client.get("/api/v1/episodes").json()["items"]
    (machine,) = ep["machines"]
    assert (machine["id"], set(machine["targets"])) == (proxy["id"], {PROXY, SITE})
    assert ep["served_by"] == [{"site": SITE, "by": [{"id": nas["id"], "name": "NAS"}]}]
    # the events stay as the tools wrote them
    assert {e["target"] for e in ep["items"]} == {PROXY, SITE}
    listed = client.get("/events").text
    assert '<strong class="place">Proxy</strong>' in listed
    assert SITE in listed
    page = client.get(f"/episodes/{ep['first_event_id']}").text
    assert f"NAS serves {SITE} from behind the proxy." in page
    # its page lists the events under any of its names
    assert len(client.get(f"/api/v1/assets/{proxy['id']}").json()["events"]) == 2


def test_who_reached_the_same_machine_counts_every_name(client: TestClient) -> None:
    now = datetime.now(UTC).replace(microsecond=0)
    at = now - timedelta(minutes=20)
    _process(
        client,
        [ev(actor="203.0.113.40", type_="scan", target=PROXY, observed=at)],
        at,
        source="ids",
    )
    other = ev(actor="198.51.100.9", type_="probing", target=SITE, observed=at)
    _process(client, [other], at, source="crowdsec")
    rt = runtime_of(client)
    episodes = client.get("/api/v1/episodes").json()["items"]
    first = next(e for e in episodes if e["actor"] == "203.0.113.40")["first_event_id"]

    async def answers() -> dict[str, Any]:
        episode = await load_episode(rt, first)
        assert episode is not None
        return dict((await assess(rt, episode, now))["answers"])

    assert call(client, answers)["group"]["same_target"] == 0
    _declare(client, name="Proxy", ip=PROXY, other_names=[SITE])
    found = call(client, answers)
    assert found["group"]["same_target"] == 1
    (target,) = found["concerns"]["targets"]
    assert (target["known"], target["device"]) == (True, "Proxy")


def test_a_name_is_one_devices(client: TestClient) -> None:
    _declare(client, name="Proxy", ip=PROXY, other_names=[SITE])
    for body in (
        {"name": "Two", "ip": "192.0.2.30", "other_names": [SITE]},
        {"name": "Two", "ip": "192.0.2.30", "other_names": [PROXY]},
    ):
        assert client.post("/api/v1/assets?site=default", json=body).status_code == 409
    for bad in (["not a name"], ["localhost"], [f"h{i}.example.org" for i in range(51)]):
        body = {"name": "Two", "ip": "192.0.2.30", "other_names": bad}
        assert client.post("/api/v1/assets?site=default", json=body).status_code == 422
    body = {"name": "Two", "ip": "192.0.2.30", "serves": ["192.0.2.31"]}
    assert client.post("/api/v1/assets?site=default", json=body).status_code == 422


def test_names_can_be_taken_back_and_go_with_the_declaration(client: TestClient) -> None:
    _traffic(client, 1)
    device = _declare(client, name="Proxy", ip=PROXY, other_names=[SITE], serves=["a.example.org"])
    url = f"/api/v1/assets/{device['id']}"
    r = client.patch(url, json={"other_names": []})
    assert (r.json()["other_names"], r.json()["serves"]) == ([], ["a.example.org"])
    client.patch(url, json={"other_names": [SITE]})
    client.delete(url)
    left = client.get(url).json()
    assert (left["origin"], left["other_names"], left["serves"]) == ("discovered", [], [])
    # the audit holds tokens, never a name or an address
    rows = run_sql(
        runtime_of(client).settings,
        text("SELECT details FROM audit_entry WHERE action LIKE 'asset.%'"),
    )
    assert SITE not in json.dumps([r[0] for r in rows])
    assert rows


def test_a_proposal_is_accepted_on_the_page(client: TestClient) -> None:
    _traffic(client)
    url = "/api/v1/asset-names/proposals?site=default"
    (p,) = client.get(url).json()["items"]
    assert (p["name"], p["address"], p["actors"]) == (SITE, PROXY, 4)
    page = client.get("/settings/inventory").text
    assert "Is it the same machine?" in page
    assert "crowdsec, ids" in page
    form = {"site": "default", "name": SITE, "other": p["with"], "answer": "yes"}
    # a device without a name needs one: a person declares it
    assert client.post("/settings/inventory/same-machine", data=form).status_code == 422
    r = client.post(
        "/settings/inventory/same-machine",
        data={**form, "device_name": "Proxy"},
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    device = client.get(f"/api/v1/assets/{p['with']}").json()
    assert (device["name"], device["other_names"]) == ("Proxy", [SITE])
    assert client.get(url).json()["items"] == []


def test_a_refused_proposal_does_not_come_back(client: TestClient) -> None:
    _traffic(client)
    url = "/api/v1/asset-names/proposals?site=default"
    (p,) = client.get(url).json()["items"]
    refused = "/api/v1/asset-names/refused?site=default"
    assert client.post(refused, json={"name": "x.example.org", "other": "y"}).status_code == 404
    body = {"name": p["name"], "other": p["with"]}
    assert client.post(refused, json=body).status_code == 204
    assert client.get(url).json()["items"] == []
    assert client.post(refused, json=body).status_code == 404
    assert client.get(f"/api/v1/assets/{p['with']}").json()["other_names"] == []


def test_the_device_form_keeps_and_clears_the_names(client: TestClient) -> None:
    device = _declare(client, name="Proxy", ip=PROXY)
    url = f"/settings/inventory/assets/{device['id']}"
    form = {"name": "Proxy", "ip": PROXY, "other_names": f"{SITE}\r\n203.0.113.1", "serves": ""}
    assert client.post(url + "/edit", data=form, follow_redirects=False).status_code == 303
    assert client.get(f"/api/v1/assets/{device['id']}").json()["other_names"] == [
        SITE,
        "203.0.113.1",
    ]
    assert SITE in client.get(url).text
    bad = client.post(url + "/edit", data={**form, "other_names": "not/a/name"})
    assert bad.status_code == 422
    assert "one host name or address per line" in bad.text


def test_the_configuration_file_can_say_it(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    device = {"name": "Proxy", "ip": PROXY, "other_names": [SITE]}
    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"], "devices": [device]}],
        sources=[{"name": "echo", "plugin": "echo", "secret_file": secret_file}],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        (found,) = c.get("/api/v1/assets").json()["items"]
        assert (found["other_names"], found["managed_by"]) == ([SITE], "config")
