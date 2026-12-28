"""Exposure check (ADR 0058): what Shodan or Censys see on the site's own public addresses,
read with the user's key, compared read after read, and a KEV weakness raising the level.

Public test addresses are Quad9's (9.9.9.9, 149.112.112.112), as in the public-address tests:
the site's public addresses refuse documentation ranges.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.explain import explain
from teufelsberg.feeds import FeedCore
from teufelsberg.feeds.exposure import (
    MAX_EVENTS,
    ExposureFeed,
    ExposureOptions,
    Read,
    Seen,
    Service,
    addresses,
    compare,
    digest,
    lookup,
    parse_censys,
    parse_shodan,
)
from teufelsberg.feeds.http import FeedError
from teufelsberg.plugins.api import check_state

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of

OWN, OTHER = "9.9.9.9", "149.112.112.112"
KEY = "sh0dan-test-key"
NOW = datetime(2026, 12, 9, 16, 0, tzinfo=UTC)
KEV_CVE, PLAIN_CVE = "CVE-2023-48795", "CVE-2021-41617"

SHODAN = {
    "ip_str": OWN,
    "ports": [22, 443, 8443],
    "data": [
        {
            "port": 22,
            "transport": "tcp",
            "product": "OpenSSH",
            "version": "8.2p1",
            "vulns": {KEV_CVE: {"cvss": 5.9}, PLAIN_CVE: {"cvss": 7.0}},
        },
        {"port": 443, "transport": "tcp", "product": "nginx\x07<b>", "version": "1.18.0"},
        {"port": "bad"},
    ],
}
CENSYS = {
    "result": {
        "resource": {
            "ip": OWN,
            "services": [
                {
                    "port": 22,
                    "transport_protocol": "TCP",
                    "protocol": "SSH",
                    "software": [{"product": "openssh", "version": "8.2p1"}],
                    "vulns": [{"id": KEV_CVE}],
                },
                {"port": 500, "transport_protocol": "UDP", "protocol": "IKE"},
            ],
        }
    }
}


def _kev(cve: str) -> str:
    return "listed" if cve == KEV_CVE else "absent"


# --- what a provider says ----------------------------------------------------------------


def test_shodan_services_and_weaknesses() -> None:
    seen = parse_shodan(SHODAN)
    keys = sorted(s.key for s in seen.services)
    assert keys == ["22/tcp", "443/tcp", "8443/tcp"]  # 8443 only in "ports": kept, no label
    labels = {s.key: s.label for s in seen.services}
    assert labels["22/tcp"] == "OpenSSH 8.2p1"
    assert labels["443/tcp"] == "nginx <b> 1.18.0"  # control characters gone; escaped on pages
    assert seen.cves == {KEV_CVE, PLAIN_CVE}
    assert seen.cve_port[KEV_CVE] == "22/tcp"


def test_censys_services_and_weaknesses() -> None:
    seen = parse_censys(CENSYS)
    assert sorted(s.key for s in seen.services) == ["22/tcp", "500/udp"]
    assert {s.key: s.label for s in seen.services}["500/udp"] == "IKE"
    assert seen.cves == {KEV_CVE}


@pytest.mark.parametrize(
    ("parse", "bad"),
    [
        (parse_shodan, []),
        (parse_shodan, "x"),
        (parse_censys, []),
        (parse_censys, {"result": {}}),
        (parse_censys, {"result": {"resource": "x"}}),
    ],
)
def test_a_wrong_shape_is_refused(parse: Callable[[Any], Seen], bad: Any) -> None:
    with pytest.raises(FeedError, match="host record"):
        parse(bad)


def test_a_record_without_services_is_empty() -> None:
    seen = parse_shodan({"data": "x"})
    assert seen.services == ()
    assert not seen.cves


def _lookup(options: ExposureOptions, handler: Callable[[httpx.Request], httpx.Response]) -> Any:
    async def go() -> Any:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            return await lookup(http, options, KEY, OWN)

    return asyncio.run(go())


def _options(**kw: Any) -> ExposureOptions:
    return ExposureOptions.model_validate({"key_file": "/run/secrets/key", **kw})


def test_requests_carry_the_key_where_each_provider_wants_it() -> None:
    asked: list[httpx.Request] = []

    def answer(body: Any) -> Callable[[httpx.Request], httpx.Response]:
        def handler(request: httpx.Request) -> httpx.Response:
            asked.append(request)
            return httpx.Response(200, json=body)

        return handler

    _lookup(_options(), answer(SHODAN))
    _lookup(_options(provider="censys", organization_id="1234abcd-0000"), answer(CENSYS))
    shodan, censys = asked
    assert shodan.url.host == "api.shodan.io"
    assert shodan.url.path == f"/shodan/host/{OWN}"
    assert shodan.url.params["key"] == KEY
    assert censys.url.host == "api.platform.censys.io"
    assert censys.url.path == f"/v3/global/asset/host/{OWN}"
    assert censys.headers["authorization"] == f"Bearer {KEY}"
    assert censys.url.params["organization_id"] == "1234abcd-0000"


def test_no_data_is_none_and_errors_never_repeat_the_key() -> None:
    assert _lookup(_options(), lambda r: httpx.Response(404, json={"error": "No info"})) is None
    for status in (401, 302, 429):
        with pytest.raises(FeedError) as exc:
            _lookup(
                _options(),
                lambda r, s=status: httpx.Response(
                    s, headers={"Location": "https://elsewhere.example/"}
                ),
            )
        assert KEY not in str(exc.value)
    with pytest.raises(FeedError) as redirect:
        _lookup(
            _options(), lambda r: httpx.Response(302, headers={"Location": "https://x.example"})
        )
    assert redirect.value.code == "redirect_with_key"  # never followed with the key


def test_at_most_32_addresses_a_read() -> None:
    one = ipaddress.ip_network(f"{OWN}/32")
    block = ipaddress.ip_network("9.9.9.0/30")  # two hosts
    wide = ipaddress.ip_network("149.112.112.0/24")  # 254 hosts
    picked, left = addresses([one, block])
    assert picked == ["9.9.9.1", "9.9.9.2", OWN]
    assert left == 0
    picked, left = addresses([wide, one])
    assert len(picked) == 32
    assert left == 254 + 1 - 32
    v6 = ipaddress.ip_network("2620:fe::fe/127")
    assert addresses([v6])[0] == ["2620:fe::fe", "2620:fe::ff"]


# --- comparing reads -------------------------------------------------------------------


def _read(seen: dict[str, Seen | None], not_checked: int = 0) -> Read:
    return Read(dict(seen), not_checked)


def _types(events: list[Any]) -> list[str]:
    return [e.type for e in events]


def test_the_first_read_is_a_baseline_with_one_event_per_kev_weakness() -> None:
    seen = parse_shodan(SHODAN)
    events, state = compare(_read({OWN: seen, OTHER: None}, 3), {}, "shodan", _kev, NOW)
    assert _types(events) == ["exposure.baseline", "exposure.cve_new"]
    base, kev = events
    assert base.attributes == {
        "exposure_provider": "Shodan",
        "exposure_checked": 2,
        "exposure_no_data": 1,
        "exposure_not_checked": 3,
        "exposure_services": 3,
        "exposure_cves": 2,
        "exposure_kev": 1,
    }
    assert kev.category == "vulnerability"
    assert kev.target == OWN
    assert kev.attributes["cve"] == KEV_CVE
    assert kev.attributes["kev_listed"] is True
    assert kev.attributes["exposed"] is True
    assert kev.attributes["exposure_port"] == 22
    check_state(state)  # digests, ports and CVE ids: never an address
    assert OWN not in json.dumps(state)
    assert set(state["hosts"]) == {digest(OWN)}


def test_later_reads_say_what_changed_and_only_that() -> None:
    first = parse_shodan(SHODAN)
    _, state = compare(_read({OWN: first}), {}, "shodan", _kev, NOW)
    events, _ = compare(_read({OWN: first}), state, "shodan", _kev, NOW)
    assert events == []  # nothing new
    later = Seen(
        (Service(22, "tcp", "OpenSSH 9.6"), Service(3389, "tcp", "RDP")),
        frozenset({KEV_CVE, "CVE-2024-0001"}),
        {"CVE-2024-0001": "3389/tcp"},
    )
    events, _state2 = compare(_read({OWN: later}), state, "shodan", _kev, NOW)
    assert sorted(_types(events)) == [
        "exposure.cve_new",
        "exposure.service_gone",
        "exposure.service_gone",
        "exposure.service_new",
    ]
    new = next(e for e in events if e.type == "exposure.service_new")
    assert new.attributes["exposure_port"] == 3389
    assert new.attributes["exposure_service"] == "RDP"
    gone = sorted(
        e.attributes["exposure_port"] for e in events if e.type == "exposure.service_gone"
    )
    assert gone == [443, 8443]
    cve = next(e for e in events if e.type == "exposure.cve_new")
    assert cve.attributes["cve"] == "CVE-2024-0001"
    assert cve.attributes["kev_listed"] is False
    assert cve.severity == 50


def test_a_weakness_kev_lists_later_is_said_again() -> None:
    seen = parse_shodan(SHODAN)
    _, state = compare(_read({OWN: seen}), {}, "shodan", lambda c: "unknown", NOW)
    events, _ = compare(_read({OWN: seen}), state, "shodan", _kev, NOW)
    assert [(e.type, e.attributes["cve"]) for e in events] == [("exposure.cve_new", KEV_CVE)]
    assert events[0].attributes["kev_listed"] is True
    assert events[0].severity == 80


def test_no_data_never_reads_as_closed() -> None:
    seen = parse_shodan(SHODAN)
    _, state = compare(_read({OWN: seen}), {}, "shodan", _kev, NOW)
    events, kept = compare(_read({OWN: None}), state, "shodan", _kev, NOW)
    assert events == []  # nothing reported gone
    assert kept["hosts"][digest(OWN)] == state["hosts"][digest(OWN)]


def test_an_address_taken_out_is_forgotten_and_floods_are_summed_up() -> None:
    seen = parse_shodan(SHODAN)
    _, state = compare(_read({OWN: seen}), {}, "shodan", _kev, NOW)
    _, state2 = compare(_read({OTHER: Seen((), frozenset())}), state, "shodan", _kev, NOW)
    assert digest(OWN) not in state2["hosts"]
    many = Seen(tuple(Service(p, "tcp", None) for p in range(1000, 1100)), frozenset())
    events, _ = compare(_read({OTHER: many}), state2, "shodan", _kev, NOW)
    assert len(events) == MAX_EVENTS
    assert events[-1].type == "exposure.more"
    assert events[-1].attributes["exposure_more"] == 100 - (MAX_EVENTS - 1)


def test_a_broken_kev_lookup_never_breaks_a_read() -> None:
    def broken(cve: str) -> str:
        raise RuntimeError("no catalogue")

    events, _ = compare(_read({OWN: parse_shodan(SHODAN)}), {}, "shodan", broken, NOW)
    assert _types(events) == ["exposure.baseline"]


# --- end to end ------------------------------------------------------------------------------


@pytest.fixture
def client(
    make_settings: Callable[..., Settings],
    secret_file: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[TestClient]:
    async def idle(self: ExposureFeed, ctx: Any, core: Any) -> None:
        while not await ctx.pause(3600):
            pass

    monkeypatch.setattr(ExposureFeed, "run_feed", idle)
    key = tmp_path / "shodan.key"
    key.write_text(KEY + "\n")
    settings = make_settings(
        sites=[{"name": "default", "public_addresses": [OWN]}],
        sources=[
            {"name": "echo", "plugin": "echo", "secret_file": secret_file},
            {"name": "exposure", "plugin": "exposure-check", "options": {"key_file": str(key)}},
        ],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _poll(c: TestClient, body: Any, status: int = 200) -> list[httpx.Request]:
    rt = runtime_of(c)
    src = rt.sources["exposure"]
    ctx = rt.plugin_host.context("exposure")
    core = FeedCore(
        rt.sessionmaker,
        src.site_id,
        src.id,
        rt.freshness.writer,
        rt.ingest.indicators,
        kev=_kev,
    )
    asked: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(request)
        return httpx.Response(status, json=body)

    async def go() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            options = ExposureOptions.model_validate(dict(src.options))
            await ExposureFeed().poll(ctx, core, http, options, gap_s=0)

    call(c, go)
    return asked


def _events(c: TestClient) -> list[dict[str, Any]]:
    return list(c.get("/api/v1/events", params={"source": "exposure"}).json()["items"])


def test_a_kev_weakness_on_a_public_address_raises_the_level_to_three(client: TestClient) -> None:
    asked = _poll(client, SHODAN)
    assert [r.url.path for r in asked] == [f"/shodan/host/{OWN}"]
    types = sorted(e["type"] for e in _events(client))
    assert types == ["exposure.baseline", "exposure.cve_new"]
    service = runtime_of(client).engine_service
    assert service is not None
    call(client, lambda: service.step(datetime.now(UTC)))
    data = client.get("/api/v1/level?site=default").json()[0]
    assert data["level"] == 3
    assert "exposure.kev_on_public_address" in json.dumps(data["explanation"]["triggers"])
    cve = next(e for e in _events(client) if e["type"] == "exposure.cve_new")
    page = client.get(f"/events/{cve['id']}").text
    assert "reports a known weakness on port 22/tcp of your public" in page
    assert "exploited in the wild" in page
    assert "No product in your inventory" not in page  # the inventory says nothing here
    detail = client.get("/api/v1/sources/exposure").json()
    assert detail["status"] == "ok"
    assert OWN not in json.dumps(detail.get("definition"))


def test_exposure_events_are_not_attacks_on_the_display(client: TestClient) -> None:
    from teufelsberg.display_data import _hostile

    _poll(client, SHODAN)
    rt = runtime_of(client)

    async def rows() -> list[Any]:
        from sqlalchemy import select

        from teufelsberg.db.models import Event

        async with rt.sessionmaker() as s:
            return list(await s.scalars(select(Event).where(Event.type.like("exposure.%"))))

    found = call(client, rows)
    assert found
    assert not any(_hostile(e) for e in found)


def test_without_public_addresses_the_source_says_so(
    make_settings: Callable[..., Settings], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def idle(self: ExposureFeed, ctx: Any, core: Any) -> None:
        while not await ctx.pause(3600):
            pass

    monkeypatch.setattr(ExposureFeed, "run_feed", idle)
    key = tmp_path / "k"
    key.write_text(KEY)
    settings = make_settings(
        sources=[
            {"name": "exposure", "plugin": "exposure-check", "options": {"key_file": str(key)}}
        ]
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        assert _poll(c, SHODAN) == []  # nothing asked
        detail = c.get("/api/v1/sources/exposure").json()
        assert detail["status"] == "error"
        assert detail["last_error_code"] == "no_public_addresses"


def test_a_refused_key_and_a_rate_limit_stop_the_read(client: TestClient) -> None:
    _poll(client, {"error": "invalid key"}, status=401)
    detail = client.get("/api/v1/sources/exposure").json()
    assert (detail["status"], detail["last_error_status"]) == ("error", 401)
    assert "the key is wrong" in client.get("/settings/sources/exposure").text
    _poll(client, SHODAN)  # good again
    _poll(client, {}, status=429)
    detail = client.get("/api/v1/sources/exposure").json()
    assert detail["status"] == "ok"
    assert detail["last_error_code"] == "rate_limited"
    assert KEY not in json.dumps(detail)


# --- explanations -----------------------------------------------------------------------------


def _explain(kind: str, category: str = "network", **a: Any) -> dict[str, Any]:
    return dict(explain({"type": kind, "category": category, "attributes": a}))


def test_each_exposure_event_is_explained_with_its_provider() -> None:
    base = _explain(
        "exposure.baseline",
        exposure_provider="Censys",
        exposure_checked=2,
        exposure_no_data=1,
        exposure_not_checked=4,
        exposure_services=3,
        exposure_cves=1,
        exposure_kev=0,
    )
    text = " ".join(p["text"] for p in base["what"])
    assert "what Censys sees from the internet on 2 public" in text
    assert "does not mean nothing is reachable" in text
    assert "4 address(es) of the site were not checked" in text
    assert base["what"][0]["by"] == "Censys"
    new = _explain(
        "exposure.service_new",
        exposure_provider="Shodan",
        exposure_address=OWN,
        exposure_port=3389,
        exposure_transport="tcp",
        exposure_service="RDP",
    )
    assert new["what"][0]["text"].startswith("Shodan sees a new service on your public address")
    assert "close the port" in new["means"]
    gone = _explain(
        "exposure.service_gone", exposure_provider="Shodan", exposure_address=OWN, exposure_port=22
    )
    assert "no longer sees port 22/tcp" in gone["what"][0]["text"]
    kev = _explain(
        "exposure.cve_new",
        "vulnerability",
        exposure_provider="Shodan",
        exposure_address=OWN,
        cve=KEV_CVE,
        kev_listed=True,
    )
    assert "exploited in the wild" in kev["means"]
    plain = _explain(
        "exposure.cve_new", "vulnerability", exposure_provider="Shodan", exposure_address=OWN
    )
    assert "can be wrong about a patched system" in plain["means"]
    # an unknown provider name is no source of words: the category sentence stays
    odd = _explain("exposure.service_new", exposure_provider="<script>", exposure_address=OWN)
    assert odd["basis"] == "category"


def test_setting_the_addresses_reads_them_at_once(
    make_settings: Callable[..., Settings], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The address set after the source said "no public addresses"
    stayed unread until the next daily read."""

    async def idle(self: ExposureFeed, ctx: Any, core: Any) -> None:
        while not await ctx.pause(3600):
            pass

    monkeypatch.setattr(ExposureFeed, "run_feed", idle)
    key = tmp_path / "k"
    key.write_text(KEY)
    settings = make_settings(
        sources=[
            {"name": "exposure", "plugin": "exposure-check", "options": {"key_file": str(key)}}
        ]
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        core = runtime_of(c).plugin_host._feeds["exposure"]
        assert not core.fetch_now.is_set()
        answer = c.put(
            "/api/v1/sites/default/settings/public_addresses",
            json={"addresses": [OWN], "revision": 0},
        )
        assert answer.status_code == 200
        assert core.fetch_now.is_set()
