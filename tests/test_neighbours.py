# ruff: noqa: F811  (the client fixture comes from test_ai_checks)
"""Addresses of the same network, seen together (ADR 0070, point 4): neighbours share an
organisation, or without one a /24; a group is neighbours whose episodes overlap within
10 minutes and share a target or a type. One row in the list, its episodes inside;
worked out when read."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from starlette.testclient import TestClient

from teufelsberg.geoip import Organisation
from teufelsberg.neighbours import groups, network_key

from .ingest_support import _process, ev
from .test_ai_checks import client  # noqa: F401 - fixture

T = datetime(2026, 12, 13, 0, 21, tzinfo=UTC)


def _ep(actor: str, at: datetime, minutes: int = 1, **kw: Any) -> dict[str, Any]:
    return {
        "id": f"ep-{actor}-{at:%H%M}",
        "actor": actor,
        "first_seen_at": at.isoformat(),
        "last_seen_at": (at + timedelta(minutes=minutes)).isoformat(),
        "targets": kw.get("targets", ["cloud.example.net"]),
        "types": kw.get("types", ["http-probing"]),
        "events": 3,
        "max_severity": 30,
        "outcome": kw.get("outcome", "blocked"),
        "items": [{"actor_internal": kw.get("internal", False)}],
    }


def _none(ip: str) -> Organisation | None:
    return None


def test_four_consecutive_addresses_are_one_group() -> None:
    """A real-world pattern: four consecutive addresses of one /24, the
    same probes against the same host, within one minute."""
    eps = [_ep(f"203.0.113.{i}", T) for i in range(10, 14)]
    (g,) = groups(eps, _none)
    assert g["label"] == "203.0.113.0/24"
    assert g["by_organisation"] is False
    assert len(g["actors"]) == 4
    assert g["events"] == 12
    assert g["outcome"] == "blocked"


def test_apart_in_time_or_in_what_they_do_is_no_group() -> None:
    assert (
        groups([_ep("203.0.113.10", T), _ep("203.0.113.11", T + timedelta(hours=1))], _none) == []
    )
    other = _ep("203.0.113.11", T, targets=["mail.example.net"], types=["ssh-bf"])
    assert groups([_ep("203.0.113.10", T), other], _none) == []
    # a shared type is enough
    same_type = _ep("203.0.113.11", T, targets=["mail.example.net"])
    assert len(groups([_ep("203.0.113.10", T), same_type], _none)) == 1


def test_one_organisation_joins_different_prefixes() -> None:
    def org(ip: str) -> Organisation | None:
        return Organisation(64500, "Example Hosting, LLC")

    (g,) = groups([_ep("203.0.113.10", T), _ep("198.51.100.20", T)], org)
    assert g["label"] == "Example Hosting, LLC (AS64500)"
    assert g["by_organisation"] is True
    assert network_key("2001:db8::1", _none) == ("net2001:db8::/48", "2001:db8::/48")


def test_inside_addresses_and_a_single_actor_are_never_grouped() -> None:
    assert (
        groups([_ep("192.0.2.10", T, internal=True), _ep("192.0.2.11", T, internal=True)], _none)
        == []
    )
    assert (
        groups([_ep("203.0.113.10", T), _ep("203.0.113.10", T + timedelta(minutes=20))], _none)
        == []
    )


def test_another_outcome_stays_visible() -> None:
    eps = [_ep("203.0.113.10", T), _ep("203.0.113.11", T, outcome="not_blocked")]
    (g,) = groups(eps, _none)
    assert g["outcome"] == "not_blocked"
    assert g["not_blocked"] == 1


def test_the_event_list_shows_one_row_per_group(client: TestClient) -> None:
    now = datetime.now(UTC)
    _process(client, [ev(actor=f"203.0.113.{i}", type_="probe") for i in (10, 11, 12)], now)
    _process(client, [ev(actor="198.51.100.200", type_="probe")], now)  # another network
    page = client.get("/events").text
    assert page.count('class="episode neighbours"') == 1
    assert "3 addresses in 203.0.113.0/24" in page
    assert "198.51.100.200" in page  # alone: its own row
    for i in (10, 11, 12):  # none hidden: each episode inside the group
        assert f"203.0.113.{i}" in page
