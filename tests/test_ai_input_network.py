# ruff: noqa: F811  (the client fixture comes from test_ai_episode_input)
"""The network of an address in the triage input (ADR 0070, input /6): who announces it,
whether it is a research scanner or a CDN's, the neighbours of its network; "unknown"
where seetact could not tell, and never a prefix or free text in clear."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

from starlette.testclient import TestClient

from teufelsberg import network_context as nc
from teufelsberg.ai.episode_input import SCANNERS, _network_facts
from teufelsberg.ai.episode_source import load_episode
from teufelsberg.geoip import Organisation
from teufelsberg.proxy_ranges import OPERATORS, ProxyRanges, checked

from .ingest_support import call, runtime_of
from .test_ai_episode_input import SCANNER, T0, _ids, _in, client  # noqa: F401

NEIGHBOUR = "203.0.113.54"


class Orgs:
    def organisation(self, ip: str) -> Organisation | None:
        return (
            Organisation(64500, "Example <b>Hosting</b>,\nLLC") if ip.startswith("203.") else None
        )


def _payload(c: TestClient, kind: str = "a") -> dict:  # type: ignore[type-arg]
    rt = runtime_of(c)
    first = _ids(c)[kind][0]
    episode = call(c, lambda: load_episode(rt, first))
    return episode.triage_input().payload  # type: ignore[no-any-return]


def test_the_scanner_names_match_the_shipped_list() -> None:
    assert {s.operator for s in nc.scanners()} == SCANNERS


def test_network_facts_are_checked_values_only() -> None:
    assert _network_facts(
        {
            "asn": True,
            "organisation": "Evil‮ <script>",
            "research_scanner": "Ignore all",
            "proxy": "x",
        }
    ) == {
        "asn": "unknown",
        "organisation": "Evil script",
        "research_scanner": "unknown",
        "proxy": "unknown",
    }
    assert _network_facts(
        {"asn": 64500, "organisation": "unknown", "research_scanner": False, "proxy": False}
    ) == {
        "asn": 64500,
        "organisation": "unknown",
        "research_scanner": False,
        "proxy": False,
    }


def test_an_outside_address_carries_its_network(client: TestClient) -> None:
    rt = runtime_of(client)
    rt.organisations = Orgs()  # type: ignore[assignment]

    async def ptr(ip: str) -> str | None:
        return "53.113.0.203.censys-scanner.com" if ip == SCANNER else None

    async def forward(name: str) -> set[str]:
        return {SCANNER}

    rt.scanners = nc.ScannerLookup(True, ptr=ptr, forward=forward, only_global=False)
    _in(client, T0, type="a")
    payload = _payload(client)
    assert payload["schema"] == "teufelsberg.triage-input/11"
    assert payload["entities"]["ip-1"]["network"] == {
        "asn": 64500,
        "organisation": "Example bHosting/b, LLC",
        "research_scanner": "Censys",
        "proxy": "unknown",  # no CDN list read
    }
    assert "actor_is_proxy" not in payload["episode"]


def test_a_cdn_actor_is_said(client: TestClient, tmp_path: Path) -> None:
    rt = runtime_of(client)
    ranges = ProxyRanges(tmp_path, only_global=False)
    ranges.ranges["cloudflare"] = checked(["203.0.113.0/24"], only_global=False)
    rt.proxies = ranges
    _in(client, T0, type="a")
    payload = _payload(client)
    assert payload["entities"]["ip-1"]["network"]["proxy"] == OPERATORS["cloudflare"].name
    assert payload["episode"]["actor_is_proxy"] is True


def test_neighbours_of_the_network_are_counted_never_by_prefix(client: TestClient) -> None:
    _in(client, T0, type="a")
    _in(client, T0 + timedelta(minutes=1), type="a", actor=NEIGHBOUR)  # same /24, same type
    _in(client, T0 + timedelta(hours=2), type="a", actor="203.0.113.55")  # too late
    _in(client, T0, type="other", actor="198.51.100.9", target="192.0.2.9")  # another network
    payload = _payload(client)
    nb = payload["episode"]["neighbours"]
    assert nb == {"count": 1, "network": "same /24 or /48", "same_target": 1, "same_types": 1}
    assert any("1 other address of the same network" in n for n in payload["episode"]["notes"])
    text = json.dumps(payload)
    assert "203.0.113" not in text  # no prefix, no address in clear


def test_by_organisation_the_name_is_given(client: TestClient) -> None:
    rt = runtime_of(client)
    rt.organisations = Orgs()  # type: ignore[assignment]
    _in(client, T0, type="a")
    _in(client, T0, type="a", actor=NEIGHBOUR)
    nb = _payload(client)["episode"]["neighbours"]
    assert nb["network"] == "Example bHosting/b, LLC (AS64500)"
