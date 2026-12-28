"""Devices declared in the configuration file (ADR 0053, point 8): synced at start,
read-only in the UI and the API, taken back when they leave the file.

Addresses are RFC 5737; MAC addresses and names are invented."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import text
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings, SiteSettings

from .conftest import csrf_header, login
from .helpers import run_sql
from .ingest_support import _process, ev, runtime_of

MAC = "00:11:22:33:44:55"
NAS = {"name": "Backup NAS", "ip": "192.0.2.50", "mac": MAC, "criticality": "high"}


def _site(devices: list[dict[str, Any]]) -> dict[str, Any]:
    return {"name": "default", "internal_networks": ["192.0.2.0/24"], "devices": devices}


def _client(
    make_settings: Callable[..., Settings], secret_file: Path, devices: list[dict[str, Any]]
) -> TestClient:
    settings = make_settings(
        sites=[_site(devices)],
        sources=[{"name": "echo", "plugin": "echo", "secret_file": secret_file}],
    )
    c = TestClient(create_app(settings), client=("198.51.100.5", 1))
    c.__enter__()
    login(c)
    c.headers.update(csrf_header(c))
    return c


def _assets(c: TestClient) -> list[dict[str, Any]]:
    return list(c.get("/api/v1/assets").json()["items"])


def _audit(c: TestClient) -> list[tuple[str, str, str]]:
    rows = run_sql(
        runtime_of(c).settings,
        text(
            "SELECT action, actor_id, details FROM audit_entry "
            "WHERE action LIKE 'asset.%' ORDER BY seq"
        ),
    )
    return [(r[0], r[1], json.dumps(r[2])) for r in rows]


# --- the file -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("device", "problem"),
    [
        ({"name": "x"}, "an address, a host name or a MAC"),
        ({"name": "outside", "ip": "198.51.100.9"}, "internal networks"),
        ({"name": "x", "mac": "00:11"}, "mac"),
        ({"name": "x", "ip": "192.0.2.9", "note": "y"}, "note"),
    ],
)
def test_the_file_refuses_a_bad_device(device: dict[str, Any], problem: str) -> None:
    with pytest.raises(ValidationError) as exc:
        SiteSettings.model_validate(_site([device]))
    assert problem in str(exc.value)


def test_a_name_or_an_address_twice_is_refused() -> None:
    with pytest.raises(ValidationError, match="declared twice"):
        SiteSettings.model_validate(_site([NAS, {**NAS, "ip": "192.0.2.51", "mac": None}]))
    with pytest.raises(ValidationError, match=r"192\.0\.2\.50"):
        SiteSettings.model_validate(_site([NAS, {"name": "Other", "ip": "192.0.2.50"}]))


# --- syncing --------------------------------------------------------------------------------


def test_devices_in_the_file_are_declared_at_start(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    c = _client(make_settings, secret_file, [NAS])
    try:
        (device,) = _assets(c)
        assert (device["name"], device["ip"], device["mac"], device["criticality"]) == (
            "Backup NAS",
            "192.0.2.50",
            MAC,
            "high",
        )
        assert (device["origin"], device["managed_by"]) == ("declared", "config")
        (entry,) = _audit(c)
        assert (entry[0], entry[1]) == ("asset.declared", "config")
        assert "192.0.2.50" not in entry[2]
        assert "Backup" not in entry[2]
    finally:
        c.__exit__(None, None, None)


def test_a_restart_changes_only_what_the_file_changed(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    c = _client(make_settings, secret_file, [NAS])
    first = _assets(c)[0]
    c.__exit__(None, None, None)
    c = _client(make_settings, secret_file, [NAS])  # same file: nothing to record
    assert _assets(c)[0]["id"] == first["id"]
    assert [a for a, _, _ in _audit(c)] == ["asset.declared"]
    c.__exit__(None, None, None)
    c = _client(make_settings, secret_file, [{**NAS, "exposed": True, "hostname": "nas"}])
    try:
        device = _assets(c)[0]
        assert (device["id"], device["zone"], device["hostname"]) == (first["id"], "exposed", "nas")
        assert [a for a, _, _ in _audit(c)] == ["asset.declared", "asset.changed"]
    finally:
        c.__exit__(None, None, None)


def test_the_file_takes_over_a_device_seen_or_declared_by_hand(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    c = _client(make_settings, secret_file, [])
    _process(c, [ev(actor="192.0.2.50")], datetime.now(UTC) - timedelta(hours=1))
    seen = _assets(c)[0]
    c.patch(f"/api/v1/assets/{seen['id']}", json={"name": "Old name"})
    c.__exit__(None, None, None)
    c = _client(make_settings, secret_file, [NAS])
    try:
        (device,) = _assets(c)
        assert (device["id"], device["name"], device["managed_by"]) == (
            seen["id"],
            "Backup NAS",
            "config",
        )
        assert device["seen"] is True  # its history stays
    finally:
        c.__exit__(None, None, None)


def test_a_device_that_leaves_the_file_is_taken_back(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    seen_one = {"name": "Printer", "ip": "192.0.2.20"}
    c = _client(make_settings, secret_file, [NAS, seen_one])
    _process(c, [ev(actor="192.0.2.20")], datetime.now(UTC) - timedelta(hours=1))
    c.__exit__(None, None, None)
    c = _client(make_settings, secret_file, [])
    try:
        (left,) = _assets(c)  # the NAS was never seen: gone; the printer stays, discovered
        assert (left["ip"], left["origin"], left["name"]) == ("192.0.2.20", "discovered", None)
        assert [a for a, _, _ in _audit(c)][-2:] == ["asset.removed", "asset.removed"]
    finally:
        c.__exit__(None, None, None)


def test_a_conflict_in_the_database_does_not_stop_the_start(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    c = _client(make_settings, secret_file, [])
    c.post(
        "/api/v1/assets?site=default",
        json={"name": "By hand", "ip": "192.0.2.50", "mac": "00:11:22:33:44:66"},
    )
    c.__exit__(None, None, None)
    c = _client(make_settings, secret_file, [NAS])  # same address, another MAC
    try:
        names = sorted(a["name"] for a in _assets(c))
        assert names == ["By hand"]  # the hand-made device keeps its address
        page = c.get("/settings/inventory?site=default").text
        assert "could not be declared" in page
    finally:
        c.__exit__(None, None, None)


# --- read-only where the file decides ------------------------------------------------------


def test_the_ui_and_the_api_leave_a_file_device_alone(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    c = _client(make_settings, secret_file, [NAS])
    try:
        device = _assets(c)[0]
        url = f"/api/v1/assets/{device['id']}"
        assert c.patch(url, json={"name": "x"}).status_code == 409
        assert c.delete(url).status_code == 409
        assert c.put(f"{url}/criticality", json={"criticality": "low"}).status_code == 409
        page = c.get(f"/settings/inventory/assets/{device['id']}").text
        assert "from the configuration file" in page
        assert "Change this device" not in page
        assert "Remove" not in page
    finally:
        c.__exit__(None, None, None)
