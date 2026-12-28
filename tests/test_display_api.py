"""The live display's data (ADR 0041): summary and feed."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from mmdb_writer import MMDBWriter
from netaddr import IPSet
from sqlalchemy import update
from starlette.testclient import TestClient

from teufelsberg import display, display_data, watching
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import EngineInput, Event, Source
from teufelsberg.engine.model import CorrelationRefreshed, EventSeen
from teufelsberg.engine.pipeline import CORRELATION_SOURCE
from teufelsberg.engine.service import dump_input
from teufelsberg.plugins.registry import available_plugins

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of

# 16 countries, one per /28 of 198.51.100.0/24 (no coordinates: their centroid is used)
COUNTRIES = ["CN", "RU", "US", "BR", "IN", "VN", "IR", "KR", "ID", "TR", "UA", "PL", "FR", "GB"]
COUNTRIES += ["JP", "MX"]


def _geo_file(path: Path) -> Path:
    w = MMDBWriter(ip_version=6, ipv4_compatible=True, database_type="DBIP-City-Lite")
    w.insert_network(
        IPSet(["203.0.113.0/24"]),
        {
            "country": {"iso_code": "NL", "names": {"en": "Netherlands"}},
            "city": {"names": {"en": "Amsterdam"}},
            "location": {"latitude": 52.37, "longitude": 4.89},
        },
    )
    w.insert_network(  # a second Dutch place, for one arc per country
        IPSet(["2001:db8:100::/48"]),
        {
            "country": {"iso_code": "NL", "names": {"en": "Netherlands"}},
            "city": {"names": {"en": "Rotterdam"}},
            "location": {"latitude": 51.92, "longitude": 4.48},
        },
    )
    for i, code in enumerate(COUNTRIES):
        w.insert_network(
            IPSet([f"198.51.100.{16 * i}/28"]),
            {"country": {"iso_code": code, "names": {"en": code}}},
        )
    w.to_db_file(str(path))
    return path


def _ip(country_index: int, host: int = 1) -> str:
    return f"198.51.100.{16 * country_index + host}"


@pytest.fixture
def client(
    make_settings: Callable[..., Settings], secret_file: Path, tmp_path: Path
) -> Iterator[TestClient]:
    settings = make_settings(
        sites=[
            {"name": "default", "internal_networks": ["192.0.2.0/24"], "country": "DE"},
            {"name": "branch", "location": {"lat": 45.07, "lon": 7.69}},
        ],
        sources=[{"name": "echo", "plugin": "echo", "secret_file": secret_file}],
        geoip={"enabled": True, "file": str(_geo_file(tmp_path / "geo.mmdb"))},
        engine={"enabled": False},
    )
    with TestClient(create_app(settings), client=("198.51.100.250", 1)) as c:
        geo = runtime_of(c).geoip
        assert geo is not None
        geo.only_global = False  # the test file uses documentation ranges
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _add(c: TestClient, *events: dict[str, Any], site: str = "default") -> None:
    rt = runtime_of(c)
    now = datetime.now(UTC)

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            for i, e in enumerate(events):
                actor = e.get("actor", "203.0.113.9")
                internal = e.get("actor_internal", bool(actor and actor.startswith("192.0.2.")))
                at = e.get("at", now - timedelta(minutes=30, seconds=i))
                s.add(
                    Event(
                        site_id=rt.site_ids[site],
                        source_id=rt.sources["echo"].id,
                        observed_at=at,
                        received_at=at,
                        last_seen_at=at,
                        count=e.get("count", 1),
                        category=e.get("category", "network"),
                        type=e.get("type", "fortigate.ips"),
                        severity=e.get("severity", 50),
                        actor=actor,
                        actor_internal=internal,
                        target=e.get("target", "192.0.2.10:443"),
                        peer=e.get("peer", None if internal else actor),
                        attributes=e.get("attributes", {}),
                        dedup_key=f"k{i}{at.timestamp()}{actor}",
                        config_version="t",
                        dismissed_at=e.get("dismissed_at"),
                        expected_by=e.get("expected_by"),
                    )
                )

    call(c, go)


def _hits(c: TestClient, *hits: tuple[str, str | None], refreshed: bool = False) -> None:
    """Correlation hits as the engine logs them: inputs of the correlation source, never
    rows of the event table (ADR 0019). ``refreshed`` repeats each hit once more."""
    rt = runtime_of(c)
    now = datetime.now(UTC)

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            inputs: list[Any] = []
            for i, (rule, tactic) in enumerate(hits):
                at = now - timedelta(minutes=20, seconds=i)
                hit_id = f"hit-{i}"
                inputs.append(
                    EventSeen(
                        at=at,
                        event_id=hit_id,
                        source_id=CORRELATION_SOURCE,
                        category="correlation",
                        type=rule,
                        severity=60,
                        actor="203.0.113.9",
                        target="192.0.2.10",
                        attributes={"attack_tactic": tactic} if tactic else {},
                        members=(f"member-{i}",),
                    )
                )
                if refreshed:
                    inputs.append(
                        CorrelationRefreshed(
                            at=at + timedelta(minutes=5),
                            event_id=hit_id,
                            type=rule,
                            severity=60,
                            members=(f"member-{i}b",),
                            attack_tactic=tactic,
                        )
                    )
            for seq, inp in enumerate(inputs, start=1):
                kind, payload = dump_input(inp)
                s.add(
                    EngineInput(
                        site_id=rt.site_ids["default"],
                        seq=seq,
                        at=inp.at,
                        kind=kind,
                        payload=payload,
                        config_version="t",
                    )
                )

    call(c, go)


def _summary(c: TestClient, site: str = "default") -> dict[str, Any]:
    display_data.forget(runtime_of(c))
    r = c.get("/api/v1/display/summary", params={"site": site})
    assert r.status_code == 200, r.text
    return dict(r.json())


# --- counters --------------------------------------------------------------------------


def test_counters_count_repeats_and_never_guess_an_outcome(client: TestClient) -> None:
    now = datetime.now(UTC)
    _add(
        client,
        {"count": 4, "attributes": {"blocked": True}},
        {"actor": "203.0.113.20", "attributes": {"action": "allowed"}},
        {"actor": "203.0.113.30"},  # the source said nothing: unknown
        {"actor": "192.0.2.5", "target": "192.0.2.6"},  # internal: not hostile
        {"actor": "203.0.113.40", "dismissed_at": now},
        {"actor": "203.0.113.50", "expected_by": "exc-1"},
        {"actor": "203.0.113.60", "at": now - timedelta(hours=30)},  # outside the window
    )
    _hits(client, ("corr.burst_then_success", "credential-access"))
    data = _summary(client)
    counters = data["counters"]
    assert counters["events"] == 4 + 1 + 1  # a hit is not an event of a tool
    assert counters["addresses"] == 3
    assert counters["blocked"] == 4
    assert counters["not_blocked"] == 0
    # one source said nothing, the other only watches and cannot know (ADR 0076)
    assert counters["outcome_unknown"] == 2
    assert counters["correlation_hits"] == 1
    assert data["state"]["confidence"]
    assert data["window_hours"] == 24


def test_correlation_hits_are_counted_once_from_the_engine_log(client: TestClient) -> None:
    """Hits live in the engine's input log, not in the event table: the counter reads
    them there, and a pattern that completes again is still one hit."""
    _hits(
        client,
        ("corr.authentication_failure_burst", "credential-access"),
        ("corr.mail_rule_forward_and_hide", "collection"),
        refreshed=True,
    )
    assert _summary(client)["counters"]["correlation_hits"] == 2


def test_a_correlation_rule_names_a_tactic_of_the_kill_chain(client: TestClient) -> None:
    """ADR 0041: a tactic comes from the source or from a correlation rule. A hit adds its
    rule's tactic once, also where no tool reports tactics; the rest stays unwatched."""
    _add(client, {"actor": "203.0.113.20"})  # an event of a tool, without a tactic
    _hits(
        client,
        ("corr.authentication_failure_burst", "credential-access"),
        ("corr.mfa_fatigue_then_success", "credential-access"),
        ("corr.outside_signin_then_execution", "execution"),
        ("corr.no_tactic_here", None),
        refreshed=True,
    )
    data = _summary(client)
    counts = {t["tactic"]: t["count"] for t in data["tactics"]}
    assert counts["credential-access"] == 2
    assert counts["execution"] == 1
    assert sum(counts.values()) == 3
    assert data["tactics_unmapped"] == 1  # the tool's event; hits are not counted here
    assert data["tactics_watched"] == 0  # echo reports no tactics
    assert not any(t["watched"] for t in data["tactics"])


def test_no_usernames_and_no_raw_attributes(client: TestClient) -> None:
    _add(client, {"attributes": {"user": "ps:alice-pseudonym", "blocked": True}})
    data = _summary(client)
    feed = client.get("/api/v1/display/feed", params={"site": "default"}).json()
    for blob in (json.dumps(data), json.dumps(feed)):
        assert "alice" not in blob
        assert '"attributes"' not in blob


# --- map -------------------------------------------------------------------------------


def test_few_attacks_still_mark_and_place_them(client: TestClient) -> None:
    _add(client, {"count": 3}, {"actor": _ip(0)})
    m = _summary(client)["map"]
    assert m["available"] is True
    assert m["credit_url"] == "https://db-ip.com"
    codes = [c["code"] for c in m["countries"]]
    assert codes == ["NL", "CN"]
    assert m["countries"][0]["class"] == 5
    assert [c["code"] for c in m["marked"]] == ["NL", "CN"]
    cn = m["marked"][1]
    assert (cn["lat"], cn["lon"]) != (None, None)  # its centroid, from Natural Earth
    amsterdam = m["arcs"][0]
    assert (amsterdam["country"], amsterdam["lat"]) == ("NL", 52.4)
    assert amsterdam["count"] == 3
    # the mark sits where the busiest arc starts, not at the country's centroid
    nl = m["marked"][0]
    assert (nl["x"], nl["y"]) == (amsterdam["x"], amsterdam["y"])


def test_many_attacks_keep_the_map_bounded(client: TestClient) -> None:
    events = [{"actor": _ip(i, h), "count": 100 - i} for i in range(len(COUNTRIES)) for h in (1, 2)]
    _add(client, *events)
    m = _summary(client)["map"]
    assert len(m["countries"]) == len(COUNTRIES)
    assert len(m["marked"]) == display_data.MARKED_COUNTRIES == 12
    assert len(m["arcs"]) == display_data.ARCS == 6
    assert {c["class"] for c in m["countries"]} == {1, 2, 3, 4, 5}
    assert m["countries"][0]["code"] == "CN"


def test_outbound_contacts_to_listed_addresses(client: TestClient) -> None:
    events = [
        {
            "actor": "192.0.2.33",
            "peer": _ip(i, 5),
            "attributes": {"c2_connection": True, "ioc_match": True, "ioc_on": "peer"},
        }
        for i in range(8)
    ]
    events.append(
        {
            "actor": "192.0.2.34",
            "peer": _ip(0, 5),
            "attributes": {"ioc_match": True, "ioc_on": "peer"},
        }
    )
    _add(client, *events)
    m = _summary(client)["map"]
    assert len(m["outbound"]) == 6
    assert m["outbound_more"] == 2
    first = m["outbound"][0]
    assert first["address"] == _ip(0, 5)
    assert first["assets"] == ["192.0.2.33", "192.0.2.34"]
    assert first["c2"] is True


def test_where_the_site_is(client: TestClient) -> None:
    assert _summary(client)["map"]["site"]["lat"] is not None  # DE centroid
    branch = _summary(client, "branch")["map"]["site"]
    assert (branch["lat"], branch["lon"]) == (45.07, 7.69)


def test_without_a_geolocation_file_the_map_says_so(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    settings = make_settings(
        sources=[{"name": "echo", "plugin": "echo", "secret_file": secret_file}],
        engine={"enabled": False},
    )
    with TestClient(create_app(settings)) as c:
        login(c)
        _add(c, {})
        data = _summary(c)
    assert data["map"]["available"] is False
    assert data["map"]["countries"] == []
    assert data["counters"]["events"] == 1


def test_only_the_most_active_addresses_are_located(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(display_data, "MAX_ADDRESSES", 2)
    _add(client, {"actor": "203.0.113.1", "count": 5}, {"actor": "203.0.113.2"}, {"actor": _ip(1)})
    m = _summary(client)["map"]
    assert m["partial"] is True
    assert [c["code"] for c in m["countries"]] == ["NL"]


# --- panels ----------------------------------------------------------------------------


def test_kill_chain_counts_tactics_in_order(client: TestClient) -> None:
    _add(
        client,
        {"attributes": {"attack_tactic": "credential-access"}, "count": 2},
        {"attributes": {"attack_tactic": "reconnaissance"}},
        {},
    )
    data = _summary(client)
    tactics = data["tactics"]
    assert [t["tactic"] for t in tactics][:3] == [
        "reconnaissance",
        "resource-development",
        "initial-access",
    ]
    assert len(tactics) == 14
    by = {t["tactic"]: t["count"] for t in tactics}
    assert by["credential-access"] == 2
    assert by["reconnaissance"] == 1
    assert data["tactics_unmapped"] == 1


def test_timeline_has_24_hours_and_matches_the_counter(client: TestClient) -> None:
    now = datetime.now(UTC)
    _add(client, {"at": now - timedelta(hours=5)}, {"at": now - timedelta(minutes=5), "count": 2})
    data = _summary(client)
    hours = data["timeline"]["hours"]
    assert len(hours) == 24
    assert sum(h["events"] for h in hours) == data["counters"]["events"] == 3
    assert hours[-1]["events"] == 2


def test_targets_and_ports_only_where_the_source_names_them(client: TestClient) -> None:
    _add(
        client,
        {"target": "192.0.2.10:443", "count": 3},
        {"target": "192.0.2.20"},
        {"target": "[2001:db8::1]:22"},
    )
    data = _summary(client)
    assert data["ports"] == [{"port": "443", "count": 3}, {"port": "22", "count": 1}]
    names = [t["name"] for t in data["targets"]]
    assert names[:2] == ["192.0.2.10", "192.0.2.20"]


def test_vulnerabilities_and_decoys_at_the_site(client: TestClient) -> None:
    now = datetime.now(UTC)
    _add(
        client,
        {
            "category": "vulnerability",
            "type": "kev.match",
            "actor": None,
            "attributes": {"cve": "CVE-2026-0001"},
            "at": now - timedelta(days=20),
        },
        {
            "category": "vulnerability",
            "type": "kev.baseline",
            "actor": None,
            "attributes": {"cves": ["CVE-2026-0001", "CVE-2026-0002"]},
        },
        {"category": "honeypot", "type": "opencanary.ssh.login_attempt", "target": "nas-backup"},
        {"category": "honeypot", "type": "opencanary.http.get", "target": "nas-backup"},
    )
    site = _summary(client)["map"]["site"]
    assert site["kev"] == 2
    assert site["decoys_touched"] == 1


def test_sources_are_listed_with_their_state(client: TestClient) -> None:
    sources = _summary(client)["sources"]
    assert [s["name"] for s in sources] == ["echo"]
    assert sources[0]["status"]


def _source_times(c: TestClient, **values: datetime | None) -> None:
    async def go() -> None:
        async with runtime_of(c).sessionmaker.begin() as s:
            await s.execute(update(Source).where(Source.config_ref == "echo").values(**values))

    call(c, go)


def test_a_source_says_its_last_sign_of_life(client: TestClient) -> None:
    now = datetime.now(UTC).replace(microsecond=0)
    _source_times(
        client,
        last_event_at=now - timedelta(minutes=10),
        last_heartbeat_at=now - timedelta(minutes=2),
    )
    (src,) = _summary(client)["sources"]
    assert src["alive_by"] == "heartbeat"
    assert datetime.fromisoformat(src["alive_at"]) == now - timedelta(minutes=2)
    assert src["liveness_known"] is True  # heartbeats arrive: someone set them up


def test_a_source_known_only_by_its_events_says_so(client: TestClient) -> None:
    now = datetime.now(UTC).replace(microsecond=0)
    _source_times(client, last_event_at=now - timedelta(minutes=10), last_heartbeat_at=None)
    (src,) = _summary(client)["sources"]
    assert src["alive_by"] == "event"
    assert datetime.fromisoformat(src["alive_at"]) == now - timedelta(minutes=10)
    assert src["liveness_known"] is False


def test_a_source_never_heard_from_has_no_sign_of_life(client: TestClient) -> None:
    _source_times(client, last_event_at=None, last_heartbeat_at=None, last_success_at=None)
    (src,) = _summary(client)["sources"]
    assert src["alive_at"] is None
    assert src["alive_by"] is None


# --- feed ------------------------------------------------------------------------------


def test_the_feed_pages_forward_with_a_cursor(client: TestClient) -> None:
    now = datetime.now(UTC)
    _add(
        client,
        {"actor": "203.0.113.1", "at": now - timedelta(minutes=3)},
        {"actor": "203.0.113.2", "at": now - timedelta(minutes=2), "dismissed_at": now},
        {"actor": "203.0.113.3", "at": now - timedelta(minutes=1), "attributes": {"blocked": True}},
    )
    first = client.get("/api/v1/display/feed", params={"site": "default"}).json()
    items = first["items"]
    assert [i["actor"] for i in items] == ["203.0.113.3", "203.0.113.2", "203.0.113.1"]
    assert items[0]["country"] == "NL"
    assert items[0]["city"] == "Amsterdam"
    assert items[0]["outcome"] == "blocked"
    assert items[1]["dismissed"] is True
    assert items[0]["band"]["key"]
    _add(client, {"actor": "203.0.113.4", "at": now})
    nxt = client.get(
        "/api/v1/display/feed", params={"site": "default", "after": first["cursor"]}
    ).json()
    assert [i["actor"] for i in nxt["items"]] == ["203.0.113.4"]
    same = client.get(
        "/api/v1/display/feed", params={"site": "default", "after": nxt["cursor"]}
    ).json()
    assert same["items"] == []
    assert same["cursor"] == nxt["cursor"]
    bad = client.get("/api/v1/display/feed", params={"site": "default", "after": "junk"})
    assert bad.status_code == 422


# --- cache and scope -------------------------------------------------------------------


def test_the_summary_is_shared_for_a_minute(client: TestClient) -> None:
    _add(client, {})
    first = _summary(client)
    _add(client, {"actor": "203.0.113.77"})
    cached = client.get("/api/v1/display/summary", params={"site": "default"}).json()
    assert cached["generated_at"] == first["generated_at"]
    assert _summary(client)["counters"]["events"] == 2  # forget() drops the cache


def test_a_screen_sees_only_its_own_site(client: TestClient) -> None:
    _add(client, {}, site="default")
    code = client.post("/display/pair").text
    start = code.index('data-code="') + len('data-code="')
    client.post(
        "/api/v1/displays/pair",
        json={"code": code[start : start + 9], "name": "wall-1", "site": "branch"},
    ).raise_for_status()
    client.get("/display/pair")
    raw = client.cookies.get(display.DISPLAY_COOKIE)
    assert raw
    client.cookies.clear()
    screen = {"Cookie": f"{display.DISPLAY_COOKIE}={raw}"}
    display_data.forget(runtime_of(client))
    data = client.get("/display/data/summary", params={"site": "default"}, headers=screen)
    assert data.status_code == 200
    assert data.json()["site"] == "branch"
    assert data.json()["counters"]["events"] == 0
    feed = client.get("/display/data/feed", params={"site": "default"}, headers=screen)
    assert feed.json()["items"] == []
    assert client.get("/display/data/summary").status_code == 401  # no credentials at all


def test_readers_choose_the_site(client: TestClient) -> None:
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    ro = {"Authorization": f"Bearer {token}"}
    r = client.get("/api/v1/display/summary", params={"site": "branch"}, headers=ro)
    assert r.status_code == 200
    assert r.json()["site"] == "branch"
    assert (
        client.get("/api/v1/display/summary", params={"site": "x"}, headers=ro).status_code == 404
    )


def test_a_huge_day_is_cut_and_says_so(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(display_data, "MAX_ROWS", 2)
    monkeypatch.setattr(display_data, "STREAM_BATCH", 1)
    _add(client, {}, {"actor": "203.0.113.2"}, {"actor": "203.0.113.3"})
    data = _summary(client)
    assert data["map"]["partial"] is True
    assert data["counters"]["events"] == 2  # the newest two, read in batches of one


def _set_status(c: TestClient, status: str) -> None:
    rt = runtime_of(c)

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            src = await s.get(Source, rt.sources["echo"].id)
            assert src is not None
            src.status = status

    call(c, go)


def test_tactics_say_which_ones_a_reporting_source_watches(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    echo = available_plugins()["echo"]
    monkeypatch.setattr(echo, "reported_tactics", frozenset({"execution", "impact"}))
    monkeypatch.setattr(echo, "normalized_attributes", None)
    _set_status(client, "ok")
    data = _summary(client)
    watched = {t["tactic"] for t in data["tactics"] if t["watched"]}
    assert watched == {"execution", "impact"}
    assert data["tactics_watched"] == 2


def test_a_silent_source_watches_nothing(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    echo = available_plugins()["echo"]
    monkeypatch.setattr(echo, "reported_tactics", frozenset({"impact"}))
    monkeypatch.setattr(echo, "normalized_attributes", None)
    _set_status(client, "stale")  # silence is not safety: a quiet strip would lie
    data = _summary(client)
    assert data["tactics_watched"] == 0
    assert not any(t["watched"] for t in data["tactics"])


def test_no_source_reporting_tactics_watches_nothing(client: TestClient) -> None:
    _set_status(client, "ok")
    _add(client, {"attributes": {"attack_tactic": "discovery"}})  # a mapped webhook may
    data = _summary(client)
    assert data["tactics_watched"] == 0
    by = {t["tactic"]: t for t in data["tactics"]}
    assert by["discovery"]["count"] == 1  # what arrives still shows


# --- attack rhythm (shown when the kill chain is blind) ----------------------------------


def _cell(data: dict[str, Any], at: datetime, tz: Any = UTC) -> int | None:
    local = at.astimezone(tz)
    row = next(d for d in data["rhythm"]["days"] if d["day"] == local.date().isoformat())
    value: int | None = row["hours"][local.hour]
    return value


def test_the_rhythm_counts_hostile_events_by_hour_over_seven_days(client: TestClient) -> None:
    now = datetime.now(UTC).replace(minute=30, second=0, microsecond=0)
    two_days = now - timedelta(days=2, hours=3)
    _add(
        client,
        {"at": two_days, "count": 4},
        {"at": two_days + timedelta(minutes=10)},
        {"at": now - timedelta(hours=1), "actor": "192.0.2.5", "target": "192.0.2.6"},  # internal
        {"at": now - timedelta(hours=1), "dismissed_at": now},  # dismissed: not counted
        {
            "at": now - timedelta(hours=1),
            "actor": "192.0.2.7",
            "peer": "198.51.100.3",
            "attributes": {"c2_connection": True},
        },  # an internal host reached a C2 address: hostile
        {"at": now - timedelta(days=9)},  # outside the seven days
    )
    data = _summary(client)
    rhythm = data["rhythm"]
    assert len(rhythm["days"]) == 7
    assert all(len(d["hours"]) == 24 for d in rhythm["days"])
    assert rhythm["days"][-1]["day"] == now.date().isoformat()
    assert _cell(data, two_days) == 5
    assert _cell(data, now - timedelta(hours=1)) == 1
    assert rhythm["max"] == 5
    assert rhythm["total"] == 6
    # hours that have not come yet are not zero: they are unknown
    later = [h for h in rhythm["days"][-1]["hours"][now.hour + 1 :]]
    assert all(h is None for h in later)


def test_the_rhythm_follows_the_site_time_zone(client: TestClient) -> None:
    runtime_of(client).settings_store.runtime["sites.default.profile"] = {"timezone": "Asia/Tokyo"}
    at = datetime.now(UTC).replace(minute=15, second=0, microsecond=0) - timedelta(hours=5)
    _add(client, {"at": at})
    data = _summary(client)
    tokyo = ZoneInfo("Asia/Tokyo")
    assert data["rhythm"]["days"][-1]["day"] == datetime.now(tokyo).date().isoformat()
    assert _cell(data, at, tokyo) == 1


# --- attacker colours on the map (UI review, December 2026) ----------------------------


def test_the_map_says_which_places_a_list_names_and_which_to_look_at(client: TestClient) -> None:
    _add(
        client,
        {"count": 4, "attributes": {"ioc_match": True, "ioc_on": "actor", "blocked": True}},  # NL
        {"actor": _ip(0), "count": 2, "attributes": {"known_exploited": True}},  # CN
    )
    m = _summary(client)["map"]
    by_code = {c["code"]: c for c in m["marked"]}
    assert by_code["NL"]["listed"] == 4
    assert by_code["CN"]["listed"] == 0
    arcs = {a["country"]: a for a in m["arcs"]}
    assert arcs["NL"]["listed"] is True
    assert arcs["CN"]["listed"] is False
    assert (by_code["NL"]["look"], by_code["CN"]["look"]) == (False, True)
    assert (arcs["NL"]["look"], arcs["CN"]["look"]) == (False, True)


def test_not_on_a_list_means_something_only_with_a_list_up_to_date(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _add(client, {"actor": _ip(0)})
    assert _summary(client)["map"]["lists"] is False  # no list: every address is suspect
    echo = available_plugins()["echo"]
    monkeypatch.setattr(echo, "source_class", "ioc-feed")
    _set_status(client, "stale")
    assert _summary(client)["map"]["lists"] is False  # a stale list rules nothing out
    _set_status(client, "ok")
    assert _summary(client)["map"]["lists"] is True


# --- CrowdSec's tactics from its scenario catalogue (ADR 0056) -----------------------


def test_crowdsec_scenarios_feed_the_kill_chain(client: TestClient) -> None:
    """A CrowdSec event names no tactic; the catalogue does. A scenario the catalogue
    does not know stays unmapped, and the catalogue never adds an event."""
    _add(
        client,
        {
            "type": "crowdsecurity/http-cve-probing",
            "attributes": {"scenario": "crowdsecurity/http-cve-probing"},
        },
        {"type": "custom/unknown", "attributes": {"scenario": "custom/unknown"}},
    )
    m = _summary(client)
    by = {t["tactic"]: t for t in m["tactics"]}
    assert by["reconnaissance"]["count"] == 1
    assert by["reconnaissance"]["watched"] is True  # seen, so a source can name it
    assert m["tactics_unmapped"] == 1
    assert sum(t["count"] for t in m["tactics"]) == 1


def test_a_tactic_the_source_names_wins_over_the_catalogue(client: TestClient) -> None:
    _add(
        client,
        {
            "type": "crowdsecurity/http-cve-probing",
            "attributes": {"scenario": "crowdsecurity/http-cve-probing", "attack_tactic": "impact"},
        },
    )
    by = {t["tactic"]: t["count"] for t in _summary(client)["tactics"]}
    assert (by["impact"], by["reconnaissance"]) == (1, 0)


def test_without_a_catalogue_crowdsec_events_stay_unmapped(client: TestClient) -> None:
    runtime_of(client).scenarios = None
    _add(client, {"attributes": {"scenario": "crowdsecurity/http-cve-probing"}})
    m = _summary(client)
    assert m["tactics_unmapped"] == 1


def test_a_listed_place_always_has_its_arc(client: TestClient) -> None:
    """The United States were marked as listed, while their arc,
    from a busier unlisted place, said "not listed"; Brazil had no arc at all."""
    events = [{"actor": _ip(i), "count": 100 - i} for i in range(8)]
    events.append(
        {"actor": _ip(9, 2), "count": 1, "attributes": {"ioc_match": True, "ioc_on": "actor"}}
    )
    _add(client, *events)
    m = _summary(client)["map"]
    assert len(m["arcs"]) == display_data.ARCS
    listed = [a for a in m["arcs"] if a["listed"]]
    assert [a["country"] for a in listed] == [COUNTRIES[9]]
    assert m["arcs"][0] is listed[0] or m["arcs"][0]["listed"]  # listed places come first


# --- which places get an arc, and what a point says on hover --


def test_arcs_are_for_the_last_hour(client: TestClient) -> None:
    """An arc means "happening now": an older place keeps its mark, not its arc."""
    now = datetime.now(UTC)
    _add(
        client,
        {"actor": _ip(0), "at": now - timedelta(minutes=20)},
        {
            "actor": _ip(1),
            "count": 5,
            "at": now - timedelta(hours=3),
            "attributes": {"blocked": True},
        },
    )
    m = _summary(client)["map"]
    assert [c["code"] for c in m["marked"]] == [COUNTRIES[1], COUNTRIES[0]]
    assert [a["country"] for a in m["arcs"]] == [COUNTRIES[0]]


def test_a_place_to_look_at_keeps_its_arc_all_day(client: TestClient) -> None:
    now = datetime.now(UTC)
    _add(
        client,
        {"actor": _ip(0), "at": now - timedelta(hours=5), "attributes": {"known_exploited": True}},
        {"actor": _ip(1), "at": now - timedelta(hours=5), "attributes": {"blocked": True}},
    )
    arcs = _summary(client)["map"]["arcs"]
    assert [(a["country"], a["look"]) for a in arcs] == [(COUNTRIES[0], True)]


def test_an_unlisted_place_is_not_pushed_out_by_older_listed_ones(client: TestClient) -> None:
    """Six listed places of the day took every arc, and Poland,
    attacking a few minutes ago and on no list, had none."""
    now = datetime.now(UTC)
    listed = {"ioc_match": True, "ioc_on": "actor", "blocked": True}
    events: list[dict[str, Any]] = [
        {"actor": _ip(i), "count": 10, "at": now - timedelta(hours=2), "attributes": listed}
        for i in range(6)
    ]
    events.append({"actor": _ip(11), "at": now - timedelta(minutes=5)})  # PL
    _add(client, *events)
    m = _summary(client)["map"]
    assert [a["country"] for a in m["arcs"]] == ["PL"]
    assert {c["code"] for c in m["marked"]} >= {"PL", *COUNTRIES[:6]}


def test_recent_arcs_put_what_to_look_at_and_listed_places_first(client: TestClient) -> None:
    listed = {"ioc_match": True, "ioc_on": "actor", "blocked": True}
    events: list[dict[str, Any]] = [
        {"actor": _ip(i), "count": 50 - i, "attributes": {"blocked": True}} for i in range(8)
    ]
    events.append({"actor": _ip(9), "attributes": listed})
    events.append({"actor": _ip(10), "attributes": {"known_exploited": True}})
    _add(client, *events)
    arcs = _summary(client)["map"]["arcs"]
    assert len(arcs) == display_data.ARCS
    assert [a["country"] for a in arcs[:2]] == [COUNTRIES[10], COUNTRIES[9]]
    assert [a["country"] for a in arcs[2:]] == COUNTRIES[:4]


def test_points_carry_what_the_hover_shows(client: TestClient) -> None:
    now = datetime.now(UTC)
    _add(
        client,
        {
            "count": 3,
            "type": "crowdsecurity/http-probing",
            "at": now - timedelta(minutes=10),
            "attributes": {"blocked": True, "ioc_match": True, "ioc_feeds": ["threatfox"]},
        },
        {
            "actor": "203.0.113.20",
            "type": "crowdsecurity/http-open-proxy",
            "at": now - timedelta(minutes=40),
            "attributes": {"ioc_match": True, "ioc_feeds": ["cins-army", "<b>x</b>" * 40]},
        },
        {"actor": "203.0.113.21", "type": "fortigate.ips", "at": now - timedelta(minutes=50)},
        {"actor": "203.0.113.22", "type": "fortigate.av", "at": now - timedelta(minutes=55)},
    )
    m = _summary(client)["map"]
    for point in (m["marked"][0], m["arcs"][0]):
        d = point["detail"]
        assert d["events"] == 6
        assert d["addresses"] == 4
        assert d["blocked"] == 3
        assert d["listed"] == 4
        assert d["lists"] == ["cins-army", "threatfox"]  # feed names only, bounded
        assert d["types"] == ["http-probing", "fortigate.av", "fortigate.ips"]
        assert d["last_at"] == (now - timedelta(minutes=10)).isoformat()
    assert m["marked"][0]["detail"]["places"] == ["Amsterdam"]
    assert m["arcs"][0]["detail"] == m["marked"][0]["detail"]  # one point, one country
    assert "203.0.113" not in json.dumps(m["arcs"][0]["detail"])  # no addresses on hover


def test_an_arc_starts_at_its_countrys_mark(client: TestClient) -> None:
    """The United States' arc started from the place with recent
    events and its mark sat at the busiest place, so the arc ended away from the mark.
    One arc per country, from the mark."""
    now = datetime.now(UTC)
    _add(
        client,
        {"count": 5, "at": now - timedelta(hours=3)},  # Amsterdam: busiest, not recent
        {"actor": "2001:db8:100::1", "at": now - timedelta(minutes=5)},  # Rotterdam: recent
        {"actor": "2001:db8:100::2", "at": now - timedelta(minutes=6)},  # Rotterdam again
    )
    m = _summary(client)["map"]
    nl = next(c for c in m["marked"] if c["code"] == "NL")
    assert [a["country"] for a in m["arcs"]] == ["NL"]  # one arc, not one per place
    arc = m["arcs"][0]
    assert (arc["x"], arc["y"]) == (nl["x"], nl["y"])
    assert arc["count"] == 7
    assert nl["detail"]["places"] == ["Amsterdam", "Rotterdam"]


# --- the three questions (ADR 0076) ------------------------------------------------------


def _klass(client: TestClient, monkeypatch: pytest.MonkeyPatch, klass: str) -> None:
    """The class the display reads for the test's source."""
    source = runtime_of(client).sources["echo"].id
    monkeypatch.setattr(display_data, "_classes_of", lambda *_: {source: klass})


def test_knocks_are_addresses_and_never_something_to_look_at(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _klass(client, monkeypatch, "ids")
    _add(
        client,
        {"count": 500, "attributes": {"action": "allowed"}},
        {"actor": "203.0.113.20", "attributes": {"action": "allowed"}},
        {"actor": "203.0.113.20", "type": "x.scan"},
    )
    data = _summary(client)
    q = data["questions"]
    assert (q["inside"], q["look"], q["knocking"]) == (0, 0, 2)
    assert [c["look"] for c in data["map"]["marked"]] == [False] * len(data["map"]["marked"])


def test_an_address_counts_once_under_the_furthest_question(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _klass(client, monkeypatch, "ids")
    _add(
        client,
        {"actor": "203.0.113.20"},
        {"actor": "203.0.113.20", "attributes": {"known_exploited": True, "blocked": True}},
        {"actor": "192.0.2.5", "attributes": {"c2_connection": True}, "peer": "203.0.113.30"},
        {"actor": "192.0.2.5", "type": "x.internal_scan", "severity": 60},
    )
    q = _summary(client)["questions"]
    assert (q["inside"], q["look"], q["knocking"]) == (1, 1, 0)


def test_what_code_cannot_place_is_to_look_at_unless_it_was_stopped(client: TestClient) -> None:
    _add(
        client,
        {"actor": "203.0.113.20"},
        {"actor": "203.0.113.21", "attributes": {"blocked": True}},
    )
    q = _summary(client)["questions"]
    assert (q["look"], q["knocking"]) == (1, 0)
    assert q["inside_watched"] is False  # nobody would see an effect: the page says so


def test_a_pattern_counts_as_far_as_its_rule_says(client: TestClient) -> None:
    _hits(client, ("corr.burst_then_success", "credential-access"))
    assert _summary(client)["questions"]["inside"] == 1


def test_a_source_that_only_watches_says_seen(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(watching, "WATCHING_PLUGINS", ("echo",))
    _add(client, {"attributes": {"action": "allowed"}})
    assert client.get("/api/v1/display/feed?site=default").json()["items"][0]["outcome"] == "seen"
    # once it stopped something it can block: what passed was not blocked
    display_data.forget(runtime_of(client))
    _add(client, {"actor": "203.0.113.20", "attributes": {"blocked": True}})
    outcomes = {
        i["actor"]: i["outcome"]
        for i in client.get("/api/v1/display/feed?site=default").json()["items"]
    }
    assert outcomes == {"203.0.113.9": "not_blocked", "203.0.113.20": "blocked"}


def test_a_source_that_says_it_let_it_through_is_believed() -> None:
    said = watching.shown_outcome({"blocked": False}, "cf", set())
    assert said == "not_blocked"


def test_a_new_source_is_marked_and_a_site_of_new_sources_is_not(client: TestClient) -> None:
    now = datetime.now(UTC)
    _add(client, {"at": now - timedelta(hours=2), "count": 7})
    data = _summary(client)
    assert data["new_sources"] == []  # the first day: nothing to compare with
    rt = runtime_of(client)
    display_data.forget(rt)

    async def older() -> None:
        async with rt.sessionmaker.begin() as s:
            source = Source(
                site_id=rt.site_ids["default"],
                plugin_type="echo",
                role="evidence",
                mode="push",
                config_ref="older",
                expected_freshness_s=3600,
                status="ok",
            )
            s.add(source)
            await s.flush()
            at = now - timedelta(days=20)
            s.add(
                Event(
                    site_id=rt.site_ids["default"],
                    source_id=source.id,
                    observed_at=at,
                    received_at=at,
                    last_seen_at=at,
                    count=1,
                    category="network",
                    type="x.y",
                    severity=50,
                    dedup_key="older",
                    config_version="t",
                )
            )

    call(client, older)
    data = _summary(client)
    assert [(s["name"], s["events"]) for s in data["new_sources"]] == [("echo", 7)]
    (mark,) = data["timeline"]["sources"]
    assert (mark["name"], mark["kind"]) == ("echo", "started")
