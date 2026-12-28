"""The checks an AI investigation may ask for (ADR 0060): read-only, site-scoped,
bounded, and speaking only in aliases."""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.ai import checks
from teufelsberg.ai.checks import AliasBook, CheckContext, CheckError, run_check
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import (
    Asset,
    EpssScore,
    Event,
    InventoryItem,
    IocIndicator,
    KevMatch,
    Source,
)
from teufelsberg.ingest.indicators import FeedList

from .conftest import csrf_header, login
from .ingest_support import _process, call, runtime_of

NOW = datetime.now(UTC).replace(microsecond=0)
SCANNER = "203.0.113.53"
OTHER = "203.0.113.77"
THIRD = "198.51.100.200"
SERVER = "192.0.2.200"
CLEAR = (SCANNER, OTHER, THIRD, SERVER, "nas.example.org", "www.example.net", "alice")


@pytest.fixture
def client(make_settings: Callable[..., Settings], secret_file: Any) -> Iterator[TestClient]:
    settings = make_settings(
        sites=[
            {"name": "default", "internal_networks": ["192.0.2.0/24"], "domains": ["example.net"]},
            {"name": "branch"},
        ],
        sources=[{"name": "echo", "plugin": "echo", "secret_file": secret_file}],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _in(c: TestClient, at: datetime, **event: Any) -> None:
    body = {
        "category": "network",
        "type": "crowdsecurity/http-probing",
        "observed_at": at.isoformat(),
        "actor": SCANNER,
        "target": f"{SERVER}:443",
        "severity": 30,
        **event,
    }
    _process(c, [body], at)


def _ctx(c: TestClient, aliases: dict[str, str]) -> CheckContext:
    rt = runtime_of(c)
    return CheckContext(rt, rt.site_ids["default"], AliasBook.of(aliases), now=NOW)


def _run(c: TestClient, ctx: CheckContext, name: str, **params: Any) -> dict[str, Any]:
    async def go() -> dict[str, Any]:
        return await run_check(ctx, name, params)

    result: dict[str, Any] = call(c, go)
    text = json.dumps(result)
    for value in CLEAR:  # nothing clear, whatever the check
        assert value not in text, (name, value)
    return result


# --- aliases -----------------------------------------------------------------------


def test_the_alias_book_continues_the_triage_numbering() -> None:
    book = AliasBook.of({"ip-1": SCANNER, "ip-2": SERVER, "host-1": "nas.example.org"})
    assert book.value("ip-1", ("ip",)) == ("ip", SCANNER)
    assert book.alias("ip", OTHER) == "ip-3"
    assert book.alias("ip", OTHER) == "ip-3"
    assert book.alias("host", "fw.example.org") == "host-2"
    assert book.address(f"{SCANNER}:8080") == "ip-1"
    with pytest.raises(CheckError, match="unknown_alias"):
        book.value("ip-9", ("ip",))
    with pytest.raises(CheckError, match="wrong_alias_kind"):
        book.value("host-1", ("ip",))


# --- refused requests -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "params", "code"),
    [
        ("drop_table", {"alias": "ip-1"}, "unknown_check"),
        ("actor_history", {"alias": "ip-1", "days": 91}, "invalid_parameters"),
        ("actor_history", {"alias": "ip-1", "days": 0}, "invalid_parameters"),
        ("actor_history", {"alias": "ip-1", "sql": "1"}, "invalid_parameters"),
        ("actor_history", {"alias": SCANNER}, "invalid_parameters"),
        ("actor_history", {"alias": "ip-01"}, "invalid_parameters"),
        ("actor_history", {"alias": "ip-7"}, "unknown_alias"),
        ("actor_history", {"alias": "account-1"}, "not_applicable"),
        ("account_activity", {"alias": "account-1", "days": 31}, "invalid_parameters"),
        ("related_actors", {"alias": "ip-1", "hours": 73}, "invalid_parameters"),
        ("vulnerability", {"cve": "CVE-2024-1; DROP"}, "invalid_parameters"),
    ],
)
def test_requests_outside_the_catalogue_are_error_results(
    client: TestClient, name: str, params: dict[str, Any], code: str
) -> None:
    ctx = _ctx(client, {"ip-1": SCANNER, "account-1": "x"})
    assert _run(client, ctx, name, **params)["error"] == code


def test_parameters_that_are_not_an_object_are_refused(client: TestClient) -> None:
    ctx = _ctx(client, {"ip-1": SCANNER})

    async def go() -> dict[str, Any]:
        return await run_check(ctx, "actor_history", ["ip-1"])

    assert call(client, go) == {"error": "invalid_parameters"}


def test_any_request_gives_a_result_and_never_raises(client: TestClient) -> None:
    _in(client, NOW - timedelta(days=1))
    ctx = _ctx(client, {"ip-1": SCANNER, "host-1": "nas.example.org", "account-1": "x"})

    @settings(max_examples=60, deadline=None)
    @given(
        name=st.sampled_from(sorted(checks.CATALOGUE)),
        params=st.dictionaries(
            st.sampled_from(["alias", "days", "hours", "cve", "x"]),
            st.one_of(
                st.text(max_size=30),
                st.integers(min_value=-5, max_value=500),
                st.sampled_from(["ip-1", "host-1", "account-1", "ip-2", "CVE-2024-3400"]),
            ),
            max_size=3,
        ),
    )
    def any_request(name: str, params: dict[str, Any]) -> None:
        result = _run(client, ctx, name, **params)
        assert isinstance(result, dict)
        assert result

    any_request()


# --- histories ----------------------------------------------------------------------------


def test_actor_history_counts_by_type_and_target_in_aliases(client: TestClient) -> None:
    _in(client, NOW - timedelta(days=60))  # past the 30-day retention (first: no dedup)
    for days in (20, 10, 1):
        _in(client, NOW - timedelta(days=days))
    _in(client, NOW - timedelta(days=2), type="crowdsecurity/http-open-proxy", target=THIRD)
    _in(client, NOW - timedelta(days=1), actor=OTHER)  # another actor
    ctx = _ctx(client, {"ip-1": SCANNER, "ip-2": SERVER})
    r = _run(client, ctx, "actor_history", alias="ip-1", days=90)
    assert r["covers_days"] == 30  # retention keeps 30 days
    assert r["events"] == 4
    assert r["active_days"] == 4
    assert r["by_type"] == {"http-probing": 3, "http-open-proxy": 1}
    assert r["by_target"] == {"ip-2": 3, "ip-3": 1}  # port dropped, new alias for THIRD
    assert r["first_seen"] == (NOW - timedelta(days=20)).date().isoformat()
    assert ctx.aliases.clear["ip-3"] == THIRD


def test_target_history_names_its_actors_in_aliases(client: TestClient) -> None:
    _in(client, NOW - timedelta(days=3))
    _in(client, NOW - timedelta(days=2), actor=OTHER)
    _in(client, NOW - timedelta(days=2), actor=OTHER, target="192.0.2.201")  # another target
    ctx = _ctx(client, {"ip-1": SERVER})
    r = _run(client, ctx, "target_history", alias="ip-1", days=7)
    assert r["events"] == 2
    assert r["actors"] == 2
    assert r["by_actor"] == {"ip-2": 1, "ip-3": 1}


def test_a_check_reads_only_its_site(client: TestClient) -> None:
    _in(client, NOW - timedelta(days=1))
    rt = runtime_of(client)

    async def other_site() -> None:
        async with rt.sessionmaker.begin() as s:
            source = (await s.scalars(select(Event))).first()
            assert source is not None
            s.add(
                Event(
                    site_id=rt.site_ids["branch"],
                    source_id=source.source_id,
                    observed_at=NOW,
                    received_at=NOW - timedelta(hours=1),
                    last_seen_at=NOW,
                    category="network",
                    type="crowdsecurity/http-probing",
                    actor=SCANNER,
                    dedup_key="x",
                    config_version="x",
                )
            )

    call(client, other_site)
    r = _run(client, _ctx(client, {"ip-1": SCANNER}), "actor_history", alias="ip-1")
    assert r["events"] == 1


def test_account_activity_reads_outcomes_by_day_and_source(client: TestClient) -> None:
    auth = {"category": "authentication", "type": "vpn.login", "target": SERVER}
    _in(
        client,
        NOW - timedelta(days=2),
        **auth,
        personal={"user": "alice"},
        attributes={"outcome": "failure"},
    )
    _in(
        client,
        NOW - timedelta(days=1),
        **auth,
        actor=OTHER,
        personal={"user": "alice"},
        attributes={"outcome": "success"},
    )
    _in(
        client,
        NOW - timedelta(days=1),
        **auth,
        personal={"user": "bob"},
        attributes={"outcome": "failure"},
    )
    rt = runtime_of(client)

    async def pseudonym() -> str:
        async with rt.sessionmaker() as s:
            row = (
                await s.scalars(select(Event).where(Event.received_at == NOW - timedelta(days=2)))
            ).one()
            return str(row.attributes["user_pseudonym"])

    token = call(client, pseudonym)
    ctx = _ctx(client, {"ip-1": SCANNER, "account-1": token})
    r = _run(client, ctx, "account_activity", alias="account-1", days=7)
    assert r["events"] == 2
    assert r["by_outcome"] == {"failure": 1, "success": 1}
    assert r["by_source_address"] == {"ip-1": 1, "ip-2": 1}
    assert len(r["by_day"]) == 2


def test_related_actors_counts_others_with_the_same_types_or_targets(client: TestClient) -> None:
    _in(client, NOW - timedelta(hours=2))
    _in(client, NOW - timedelta(hours=3), actor=OTHER)  # same type and target
    _in(client, NOW - timedelta(hours=4), actor=THIRD, type="other", target="192.0.2.9")
    ctx = _ctx(client, {"ip-1": SCANNER})
    r = _run(client, ctx, "related_actors", alias="ip-1", hours=24)
    assert r["own_events"] == 1
    assert r["same_type_actors"] == 1
    assert r["by_same_type"] == {"ip-2": 1}
    assert r["by_same_target"] == {"ip-2": 1}
    # ADR 0070: OTHER is in the same /24, THIRD is not; the prefix is never given
    assert r["same_network"] == {"network": "same /24 or /48", "actors": 1, "by": {"ip-2": 1}}


# --- the site's own facts -----------------------------------------------------------------


def _inventory(c: TestClient) -> None:
    rt = runtime_of(c)
    site = rt.site_ids["default"]

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            item = InventoryItem(
                site_id=site,
                vendor="Fortinet",
                product="FortiOS",
                version="7.2.1",
                addresses=[SERVER],
                hostnames=["nas.example.org"],
            )
            s.add(item)
            await s.flush()
            s.add(KevMatch(site_id=site, inventory_item_id=item.id, cve_id="CVE-2024-21762"))
            s.add(
                EpssScore(
                    site_id=site,
                    inventory_item_id=item.id,
                    cve_id="CVE-2024-21762",
                    epss=0.94,
                    percentile=0.99,
                    score_date="2026-12-01",
                )
            )
            s.add(
                Asset(
                    site_id=site,
                    ip=SERVER,
                    hostname="nas.example.org",
                    name="Alice's NAS",
                    seen_via=["events"],
                    declared_at=NOW,
                    declared_by="person",
                )
            )

    call(c, go)


def test_asset_gives_zone_criticality_and_products_without_names(client: TestClient) -> None:
    _inventory(client)
    ctx = _ctx(client, {"ip-1": SERVER, "host-1": "nas.example.org", "ip-2": SCANNER})
    for alias in ("ip-1", "host-1"):
        r = _run(client, ctx, "asset", alias=alias)
        assert r["known"] is True
        assert r["origin"] == "declared"
        assert r["products"] == [
            {
                "vendor": "Fortinet",
                "product": "FortiOS",
                "version_known": True,
                "kev_matches": 1,
                "euvd_matches": 0,
            }
        ]
        assert "Alice" not in json.dumps(r)  # the name a person wrote
    assert _run(client, ctx, "asset", alias="ip-2")["error"] == "not_applicable"


def test_vulnerability_gives_matched_products_kev_and_epss(client: TestClient) -> None:
    _inventory(client)
    ctx = _ctx(client, {})
    r = _run(client, ctx, "vulnerability", cve="CVE-2024-21762")
    assert r["matched_products"] == [
        {
            "vendor": "Fortinet",
            "product": "FortiOS",
            "kev": True,
            "euvd": False,
            "version_certain": True,
            "exposed": False,
        }
    ]
    assert r["epss"] == {"score": 0.94, "percentile": 0.99}
    assert _run(client, ctx, "vulnerability", cve="CVE-2020-0001")["matched_products"] == []


def test_intel_names_the_lists_and_never_the_own_address(client: TestClient) -> None:
    rt = runtime_of(client)
    site = rt.site_ids["default"]
    ctx = _ctx(client, {"ip-1": SCANNER, "ip-2": OTHER})
    assert _run(client, ctx, "intel", alias="ip-1") == {"lists": "none_active"}
    rt.ingest.indicators.replace(
        site, "echo", FeedList.of("c2", [ipaddress.ip_network(f"{SCANNER}/32")])
    )

    async def listed_since() -> None:
        async with rt.sessionmaker.begin() as s:
            source = (await s.scalars(select(Source).where(Source.config_ref == "echo"))).one()
            s.add(
                IocIndicator(
                    site_id=site,
                    source_id=source.id,
                    value=f"{SCANNER}/32",
                    added_at=NOW - timedelta(days=4),
                )
            )

    call(client, listed_since)
    r = _run(client, ctx, "intel", alias="ip-1")
    assert r["listed"] is True
    assert r["c2"] is True
    assert r["lists"] == [
        {"feed": "echo", "holds": "c2", "since": (NOW - timedelta(days=4)).date().isoformat()}
    ]
    assert _run(client, ctx, "intel", alias="ip-2") == {"listed": False, "lists_checked": 1}
    rt.ingest.indicators.set_own(site, (ipaddress.ip_network(f"{OTHER}/32"),))
    assert _run(client, ctx, "intel", alias="ip-2") == {"own_address": True}


def test_site_exposure_without_an_exposure_check_says_so(client: TestClient) -> None:
    ctx = _ctx(client, {"ip-1": SCANNER})
    assert _run(client, ctx, "site_exposure") == {
        "exposure_check": False,
        "about": "the organisation's own public services, not an actor's",
    }


def test_correlations_without_hits_are_an_empty_list(client: TestClient) -> None:
    _in(client, NOW - timedelta(days=1))
    ctx = _ctx(client, {"ip-1": SCANNER})
    r = _run(client, ctx, "correlations", alias="ip-1", days=7)
    assert r == {"covers_days": 7, "rules": []}


# --- size ---------------------------------------------------------------------------------


def test_a_result_is_cut_to_its_size_limit() -> None:
    big = {"covers_days": 30, "by_type": {f"type-{i:04d}": i for i in range(2000)}}
    fitted = checks._fit(big)
    assert len(json.dumps(fitted, separators=(",", ":"))) <= checks.MAX_RESULT_BYTES
    assert fitted["truncated"] is True
    assert fitted["covers_days"] == 30


def _exposure_seen(c: TestClient) -> None:
    rt = runtime_of(c)
    site = rt.site_ids["default"]

    async def seen() -> None:
        from teufelsberg.feeds.exposure import digest

        async with rt.sessionmaker.begin() as s:
            s.add(
                Source(
                    site_id=site,
                    plugin_type="exposure-check",
                    role="feed",
                    mode="pull",
                    config_ref="exposure",
                    expected_freshness_s=86400,
                    status="ok",
                    last_success_at=NOW - timedelta(days=1),
                    plugin_state={
                        "exposure": {
                            "baseline": True,
                            "hosts": {
                                digest("198.51.100.10"): {
                                    "p": ["443/tcp", "80/tcp"],
                                    "c": ["CVE-2024-21762"],
                                    "k": ["CVE-2024-21762"],
                                }
                            },
                        }
                    },
                )
            )

    call(c, seen)


def test_site_exposure_gives_the_sites_own_services(client: TestClient) -> None:
    _exposure_seen(client)
    ctx = _ctx(client, {"ip-1": SCANNER})
    assert _run(client, ctx, "site_exposure") == {
        "exposure_check": True,
        "about": "the organisation's own public services, not an actor's",
        "read_days_ago": 1,
        "public_addresses": 1,
        "services": ["80/tcp", "443/tcp"],
        "weaknesses": 1,
        "kev_listed": 1,
    }
    # it takes no alias: the exposure is the site's, never an actor's
    assert _run(client, ctx, "site_exposure", alias="ip-1") == {"error": "invalid_parameters"}


# --- which checks fit which entity ----------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "alias", "role", "use"),
    [
        (
            "asset",
            "ip-1",
            "external_address",
            ["actor_history", "intel", "correlations", "related_actors"],
        ),
        ("target_history", "ip-1", "external_address", None),
        ("actor_history", "host-1", "site_domain", None),
        ("related_actors", "ip-2", "internal_address", None),
        ("asset", "ip-3", "site_address", None),
    ],
)
def test_a_check_on_an_entity_it_does_not_fit_is_refused_before_it_runs(
    client: TestClient, name: str, alias: str, role: str, use: list[str] | None
) -> None:
    rt = runtime_of(client)
    rt.ingest.indicators.set_own(
        rt.site_ids["default"], (ipaddress.ip_network("198.51.100.10/32"),)
    )
    ctx = _ctx(
        client,
        {
            "ip-1": SCANNER,
            "ip-2": SERVER,
            "ip-3": "198.51.100.10",
            "host-1": "www.example.net",
        },
    )
    if name == "related_actors":  # an internal address may act: fits
        assert "error" not in _run(client, ctx, name, alias=alias)
        return
    r = _run(client, ctx, name, alias=alias, **({"days": 7} if "history" in name else {}))
    assert r["error"] == "not_applicable"
    assert r["role"] == role
    assert name not in r["use"]
    if use is not None:
        assert r["use"] == use
    for other in r["use"]:  # every suggestion fits
        assert role in checks.CATALOGUE[other].fits


def test_every_check_says_in_words_what_it_fits() -> None:
    for name, check in checks.CATALOGUE.items():
        if check.fits:
            assert "for " in check.describes, name
    assert checks.CATALOGUE["site_exposure"].fits == frozenset()


def test_asset_of_a_site_domain_says_it_is_the_sites(client: TestClient) -> None:
    _exposure_seen(client)
    ctx = _ctx(client, {"host-1": "www.example.net"})
    assert _run(client, ctx, "asset", alias="host-1") == {
        "site_domain": True,
        "site_services": ["80/tcp", "443/tcp"],
    }


def test_a_long_history_names_ten_actors_and_counts_the_rest(client: TestClient) -> None:
    for n in range(1, 24):
        _in(client, NOW - timedelta(hours=n), actor=f"203.0.113.{n}")
    ctx = _ctx(client, {"ip-1": SERVER})
    r = _run(client, ctx, "target_history", alias="ip-1", days=7)
    assert r["actors"] == 23
    assert len(r["by_actor"]) == checks.TOP
    assert r["other_actors"] == 23 - checks.TOP
    # only the ten named got an alias: the alias table does not grow with the rest
    assert sorted(ctx.aliases.clear) == sorted(["ip-1", *r["by_actor"]])
