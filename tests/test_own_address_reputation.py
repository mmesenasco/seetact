"""The site's own public address on an indicator list (ADR 0057, point 3).

Public addresses are needed: Quad9's well-known 9.9.9.0/24 stands for the site's own.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.feeds import FeedCore
from teufelsberg.feeds.ioc import IocFeed, IocOptions

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of

URL = "https://lists.example/ti.txt"
OWN = "9.9.9.9"
API = "/api/v1/sites/default/settings"


@pytest.fixture
def client(
    make_settings: Callable[..., Settings], secret_file: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[TestClient]:
    async def idle(self: IocFeed, ctx: Any, core: Any) -> None:
        while not await ctx.pause(3600):
            pass

    monkeypatch.setattr(IocFeed, "run_feed", idle)
    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[
            {"name": "echo", "plugin": "echo", "secret_file": secret_file},
            {"name": "ti", "plugin": "ioc-feed", "options": {"url": URL, "interval_min": 1440}},
        ],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _poll(c: TestClient, body: bytes) -> None:
    rt = runtime_of(c)
    src = rt.sources["ti"]
    ctx = rt.plugin_host.context("ti")
    core = FeedCore(rt.sessionmaker, src.site_id, src.id, rt.freshness.writer, rt.ingest.indicators)
    transport = httpx.MockTransport(lambda request: httpx.Response(200, content=body))

    async def go() -> None:
        async with httpx.AsyncClient(transport=transport) as http:
            await IocFeed().poll(ctx, core, http, IocOptions.model_validate(dict(src.options)))

    call(c, go)


def _exposure(c: TestClient) -> list[dict[str, Any]]:
    items = c.get("/api/v1/events", params={"source": "ti"}).json()["items"]
    return [e for e in items if e["type"].startswith("exposure.")]


def _own(c: TestClient, *addresses: str) -> None:
    rev = c.get(API).json()["public_addresses"]["revision"]
    c.put(
        f"{API}/public_addresses", json={"addresses": list(addresses), "revision": rev}
    ).raise_for_status()


def test_an_own_address_on_a_list_raises_once_and_clears(client: TestClient) -> None:
    _own(client, OWN)
    _poll(client, b"9.9.9.9\n203.0.113.66\n")
    (listed,) = _exposure(client)
    assert listed["type"] == "exposure.compromised.ti"
    assert listed["actor"] == OWN
    assert listed["attributes"]["exposure_list"] == "ti"
    assert listed["attributes"]["exposure_kind"] == "malicious"
    # read again, still listed: nothing new
    _poll(client, b"9.9.9.9\n203.0.113.66\n")
    assert len(_exposure(client)) == 1
    # off the list: one event that says so
    _poll(client, b"203.0.113.66\n")
    types = sorted(e["type"] for e in _exposure(client))
    assert types == ["exposure.cleared.ti", "exposure.compromised.ti"]


def test_a_listed_block_that_covers_the_address_counts(client: TestClient) -> None:
    _own(client, "9.9.9.0/28")
    _poll(client, b"9.9.9.0/24\n")
    (listed,) = _exposure(client)
    assert (
        listed["actor"] == "9.9.9.0/28" or listed["attributes"]["exposure_address"] == "9.9.9.0/28"
    )


def test_the_existing_trigger_matches_it(client: TestClient) -> None:
    """ADR 0022: exposure.own_address_compromised, minimum level 4, was waiting for it."""
    from importlib import resources

    import yaml

    rules = yaml.safe_load(
        (resources.files("teufelsberg.engine") / "default.yaml").read_text("utf-8")
    )
    (trigger,) = [t for t in rules["triggers"] if t["id"] == "exposure.own_address_compromised"]
    _own(client, OWN)
    _poll(client, b"9.9.9.9\n")
    (listed,) = _exposure(client)
    assert listed["category"] == trigger["when"]["category"]
    assert listed["type"].startswith(trigger["when"]["type_prefix"])
    assert trigger["min_level"] >= 4


def test_without_own_addresses_nothing_happens(client: TestClient) -> None:
    _poll(client, b"9.9.9.9\n")
    assert _exposure(client) == []


def test_an_address_added_later_is_checked_at_the_next_read(client: TestClient) -> None:
    _poll(client, b"9.9.9.9\n")
    _own(client, OWN)
    assert _exposure(client) == []
    _poll(client, b"9.9.9.9\n")
    assert [e["type"] for e in _exposure(client)] == ["exposure.compromised.ti"]


def test_the_event_page_explains_it() -> None:
    from teufelsberg.explain import explain

    x = explain(
        {
            "category": "network",
            "type": "exposure.compromised.ti",
            "attributes": {
                "exposure_address": "9.9.9.9/32",
                "exposure_list": "ti",
                "exposure_kind": "c2",
            },
        }
    )
    assert (
        "Your own public address 9.9.9.9/32 is on ti as a command-and-control server"
        in x["what"][0]["text"]
    )
    assert "infected" in x["means"]
    cleared = explain(
        {
            "category": "network",
            "type": "exposure.cleared.ti",
            "attributes": {"exposure_address": "9.9.9.9/32", "exposure_list": "ti"},
        }
    )
    assert "no longer on ti" in cleared["what"][0]["text"]
