"""Host names a requester chose (ADR 0022, amended): only recognised ones are targets."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import ConfigError, Settings
from teufelsberg.db.models import Asset, Event
from teufelsberg.engine.model import SignalAdded
from teufelsberg.hosts import recognised

from .conftest import csrf_header, login
from .ingest_support import call, push, runtime_of
from .test_engine import at, engine, event

FIXTURES = Path(__file__).parent / "fixtures" / "crowdsec"


def _alert(target: str) -> bytes:
    alert = json.loads((FIXTURES / "alerts_batch.json").read_text())[0]
    for e in alert["events"]:
        e["meta"] = [m for m in e["meta"] if m["key"] != "target_fqdn"]
        e["meta"].append({"key": "target_fqdn", "value": target})
    alert["uuid"] = f"3f1c0f8e-0000-4000-8000-{abs(hash(target)) % 10**12:012d}"
    return json.dumps([alert]).encode()


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("example.com", True),
        ("www.example.com", True),
        ("WWW.Example.COM.", True),
        ("deep.sub.example.com", True),
        ("evilexample.com", False),
        ("example.com.evil.test", False),
        ("nas", True),  # an inventory host name
        ("NAS.", True),
        ("other", False),
        ("localhost-nginx-proxy-manager", False),  # the proxy's default host
    ],
)
def test_recognised(host: str, expected: bool) -> None:
    assert recognised(host, ("example.com",), {"nas"}) is expected


def test_the_default_host_is_never_recognised() -> None:
    assert not recognised(
        "localhost-nginx-proxy-manager", ("localhost-nginx-proxy-manager",), set()
    )


@pytest.mark.parametrize(
    "bad",
    [
        "https://example.com",
        "*.example.com",
        "exa mple.com",
        "",
        "-a.com",
        "192.0.2.1",  # an address is not a domain
        "2001:db8::1",
        "com",  # a top-level domain alone would cover the whole internet
        "example..com",
        "a" * 64 + ".example",  # a label longer than 63
    ],
)
def test_domains_are_validated(make_settings: Callable[..., Settings], bad: str) -> None:
    with pytest.raises((ConfigError, ValueError)):
        make_settings(sites=[{"name": "default", "domains": [bad]}])


def test_domains_are_normalised(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings(
        sites=[{"name": "default", "domains": ["Example.COM.", "Bücher.example", "example.com"]}]
    )
    # lower case, no trailing dot, Unicode names in their ASCII (IDNA) form, no duplicates
    assert settings.sites[0].domains == ["example.com", "xn--bcher-kva.example"]


def test_a_unicode_domain_recognises_its_ascii_requests() -> None:
    assert recognised("shop.xn--bcher-kva.example", ("xn--bcher-kva.example",), set())


def test_an_unverified_target_weighs_on_the_source_not_on_the_name() -> None:
    e = engine()
    names = [f"made-up-{i}.test" for i in range(10)]
    entities = set()
    for i, name in enumerate(names):
        changes = e.apply(
            event(
                at(minutes=i),
                "s-edge",
                target=None,
                requested_host=name,
                target_unverified=True,
            )
        )
        entities |= {c.entity for c in changes if isinstance(c, SignalAdded)}
    assert entities == {"source:s-edge"}


@pytest.fixture
def client(make_settings: Callable[..., Settings], secret_file: Path) -> Iterator[TestClient]:
    crowdsec = {"name": "crowdsec", "plugin": "crowdsec", "secret_file": secret_file}
    settings = make_settings(
        sites=[
            {
                "name": "default",
                "internal_networks": ["192.0.2.0/24"],
                "domains": ["example.com"],
            }
        ],
        sources=[crowdsec],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        yield c


def _events(c: TestClient) -> list[tuple[str | None, dict[str, Any]]]:
    async def go() -> list[tuple[str | None, dict[str, Any]]]:
        async with runtime_of(c).sessionmaker() as s:
            rows = await s.scalars(select(Event).order_by(Event.received_at))
            return [(r.target, r.attributes) for r in rows]

    return call(c, go)


def test_ingest_keeps_recognised_targets_and_marks_the_others(client: TestClient) -> None:
    async def add_asset() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            site_id = runtime_of(client).site_ids["default"]
            s.add(Asset(site_id=site_id, ip="192.0.2.30", hostname="nas", seen_via=["dhcp"]))

    call(client, add_asset)
    for target in ("shop.example.com", "made-up.test", "NAS"):
        assert push(client, "crowdsec", _alert(target)).status_code == 202
    rows = _events(client)
    assert [t for t, _ in rows] == ["shop.example.com", None, "NAS"]
    assert rows[1][1]["requested_host"] == "made-up.test"
    assert rows[1][1]["target_unverified"] is True
    assert "requested_host" not in rows[0][1]
    # another invented name from the same address is the same finding: merged, no new entity
    r = push(client, "crowdsec", _alert("localhost-nginx-proxy-manager"))
    assert r.json()["deduplicated"] == 1


def test_without_domains_targets_are_kept_and_the_overview_says_so(
    ingest_client: TestClient,
) -> None:
    assert push(ingest_client, "crowdsec", _alert("made-up.test")).status_code == 202
    assert (
        push(ingest_client, "crowdsec", _alert("localhost-nginx-proxy-manager")).status_code == 202
    )
    rows = _events(ingest_client)
    assert [t for t, _ in rows] == ["made-up.test", None]
    login(ingest_client)
    page = ingest_client.get("/").text
    assert "Add your domains so seetact can recognise your sites" in page
    assert '<a href="/settings/sources/crowdsec">crowdsec</a> tells seetact' in page
    assert 'href="/settings/site#domains"' in page


def _notice(make_settings: Callable[..., Settings], secret: Path, **site: Any) -> str:
    sources = [
        {"name": "edge-a", "plugin": "crowdsec", "secret_file": secret},
        {"name": "edge-b", "plugin": "crowdsec", "secret_file": secret, **site.pop("b", {})},
    ]
    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"], **site}],
        sources=sources,
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        return c.get("/").text


def test_two_sources_are_named_in_the_plural(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    page = _notice(make_settings, secret_file)
    assert "edge-a</a>, <a" in page
    assert "edge-b</a> tell seetact" in page


def test_no_notice_with_domains_or_without_an_active_source(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    assert "Add your domains" not in _notice(make_settings, secret_file, domains=["example.com"])
    page = _notice(make_settings, secret_file, b={"enabled": False})
    assert "edge-a</a> tells seetact" in page  # the paused source is not named
    assert "edge-b" not in page.split("Add your domains")[1].split("</li>")[0]


def test_the_event_page_shows_the_requested_name_as_unverified(client: TestClient) -> None:
    assert push(client, "crowdsec", _alert("made-up.test")).status_code == 202
    login(client)
    client.headers.update(csrf_header(client))
    (item,) = client.get("/api/v1/events").json()["items"]
    assert item["target"] is None
    page = client.get(f"/events/{item['id']}").text
    assert "made-up.test" in page
    assert "not one of your domains" in page
    listing = client.get("/events?view=all").text
    assert "made-up.test" in listing


def test_a_name_like_ours_is_marked(client: TestClient) -> None:
    assert push(client, "crowdsec", _alert("examp1e.com")).status_code == 202
    assert push(client, "crowdsec", _alert("made-up.test")).status_code == 202
    assert push(client, "crowdsec", _alert("www.example.com")).status_code == 202
    by_name = {a.get("requested_host", target): a for target, a in _events(client)}
    assert by_name["examp1e.com"]["lookalike_of"] == "example.com"
    assert by_name["examp1e.com"]["lookalike_kind"] == "homoglyph"
    assert "lookalike_of" not in by_name["made-up.test"]
    assert "lookalike_of" not in by_name["www.example.com"]  # ours: the target
    login(client)
    (item,) = [
        i
        for i in client.get("/api/v1/events").json()["items"]
        if i["attributes"].get("requested_host") == "examp1e.com"
    ]
    page = client.get(f"/events/{item['id']}").text
    assert "looks like your domain example.com (look-alike characters)" in page


def test_a_plugin_cannot_mark_a_name_itself(client: TestClient) -> None:
    alert = json.loads(_alert("made-up.test"))
    for e in alert[0]["events"]:
        e["meta"].append({"key": "lookalike_of", "value": "example.com"})
    push(client, "crowdsec", json.dumps(alert).encode())
    for _target, attributes in _events(client):
        assert "lookalike_of" not in attributes
