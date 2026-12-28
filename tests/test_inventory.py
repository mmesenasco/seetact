"""Inventory declared per site in the YAML: synced at startup,
audited, readable through the API. KEV matching builds on it."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import text
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings

from .conftest import login
from .helpers import run_sql

FORTI = {"vendor": "Fortinet", "product": "FortiOS", "version": "7.4.3"}
NAS = {
    "vendor": "Synology",
    "product": "DiskStation Manager",
    "aliases": [{"vendor": "Synology", "product": "DSM"}],
}


def _sites(*items: dict[str, Any], name: str = "default") -> list[dict[str, Any]]:
    return [{"name": name, "inventory": list(items)}]


def _items(client: TestClient, query: str = "") -> list[dict[str, Any]]:
    response = client.get(f"/api/v1/inventory{query}")
    assert response.status_code == 200
    data: list[dict[str, Any]] = response.json()
    return data


def _audit(settings: Settings) -> list[tuple[str, Any]]:
    rows = run_sql(
        settings,
        text(
            "SELECT action, details FROM audit_entry WHERE action LIKE 'inventory.%' ORDER BY seq"
        ),
    )
    return [(r[0], r[1]) for r in rows]


def _start(settings: Settings) -> list[dict[str, Any]]:
    with TestClient(create_app(settings)) as c:
        login(c)
        return _items(c)


def test_declared_items_are_synced_normalised_and_audited(
    make_settings: Callable[..., Settings],
) -> None:
    settings = make_settings(sites=_sites(FORTI, NAS))
    items = _start(settings)
    assert {(i["vendor"], i["product"], i["version"]) for i in items} == {
        ("fortinet", "fortios", "7.4.3"),
        ("synology", "diskstation manager", None),
    }
    nas = next(i for i in items if i["vendor"] == "synology")
    assert nas["aliases"] == [{"vendor": "synology", "product": "dsm"}]
    assert nas["site"] == "default"
    assert [a for a, _ in _audit(settings)] == ["inventory.added", "inventory.added"]


def test_restart_applies_changes_only(make_settings: Callable[..., Settings]) -> None:
    _start(make_settings(sites=_sites(FORTI, NAS)))
    settings = make_settings(sites=_sites({**FORTI, "version": "7.4.4"}))
    items = _start(settings)
    assert [(i["product"], i["version"]) for i in items] == [("fortios", "7.4.4")]
    actions = [a for a, _ in _audit(settings)]
    assert actions[2:] == ["inventory.updated", "inventory.removed"]
    _start(settings)  # unchanged: nothing new in the evidence
    assert len(_audit(settings)) == 4


def test_removing_an_item_removes_its_kev_matches(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings(sites=_sites(FORTI))
    (item,) = _start(settings)
    run_sql(
        settings,
        text(
            "INSERT INTO kev_match (id, site_id, inventory_item_id, cve_id, first_seen_at, "
            "baseline, version_certain) SELECT 'm1', site_id, id, 'CVE-2024-21762', "
            "CURRENT_TIMESTAMP, true, false FROM inventory_item"
        ),
    )
    _start(make_settings(sites=_sites()))
    assert run_sql(settings, text("SELECT count(*) FROM kev_match"))[0][0] == 0
    assert item["id"]


def test_api_filters_by_site_and_needs_read(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings(
        sites=[*_sites(FORTI), *_sites(NAS, name="branch")],
    )
    with TestClient(create_app(settings)) as c:
        assert c.get("/api/v1/inventory").status_code == 401
        login(c)
        assert [i["product"] for i in _items(c, "?site=branch")] == ["diskstation manager"]
        assert len(_items(c)) == 2
        assert c.get("/api/v1/inventory?site=nope").status_code == 404


@pytest.mark.parametrize(
    "inventory",
    [
        [FORTI, {"vendor": "FORTINET", "product": "fortios "}],  # duplicate after normalising
        [{"vendor": "", "product": "x"}],
        [
            {
                "vendor": "a",
                "product": "b",
                "aliases": [{"vendor": "a", "product": f"p{i}"} for i in range(17)],
            }
        ],
        [{"vendor": "a", "product": "b", "typo": 1}],
        [{"vendor": "a" * 201, "product": "b"}],
    ],
)
def test_invalid_inventory_is_refused(
    make_settings: Callable[..., Settings], inventory: list[dict[str, Any]]
) -> None:
    with pytest.raises(ValidationError):
        make_settings(sites=[{"name": "default", "inventory": inventory}])
